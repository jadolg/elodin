package h2

import "base:runtime"
import "core:sync"
import "elodin:dns"
import "elodin:loop"

/*
HTTP/2 framing (RFC 9113 section 4 and 6).
*/

// The 24-byte client connection preface.
PREFACE :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

FRAME_HEADER_SIZE :: 9
DEFAULT_MAX_FRAME :: 16384
DEFAULT_WINDOW :: 65535
MAX_WINDOW :: 2147483647
// The largest stream id, and the 31 bits a frame carries one in (RFC 9113 5.1.1).
MAX_STREAM_ID :: 0x7fff_ffff

/*
The receive window this end advertises, on the connection and on each stream,
client and server alike. Generous, so a peer is never throttled sending to us,
and DNS messages are tiny anyway. Well past MAX_BODY, so a stream is never given
more than this and only the connection window needs replenishing. Padding spends
the window without growing the body, so a stream is also reset once half the
window has gone (Stream.received, Client_Stream.received), rather than left to
stall with none.
*/
RECV_WINDOW :: 1 << 20
// Bound on one request or response body: a DNS message, which RFC 8484 6 holds
// to 65535 bytes.
MAX_BODY :: dns.MAX_MESSAGE
// The largest SETTINGS_MAX_FRAME_SIZE a peer may advertise (RFC 9113 6.5.2).
MAX_FRAME_SIZE_LIMIT :: (1 << 24) - 1

Frame_Type :: enum u8 {
	Data          = 0x0,
	Headers       = 0x1,
	Priority      = 0x2,
	Rst_Stream    = 0x3,
	Settings      = 0x4,
	Push_Promise  = 0x5,
	Ping          = 0x6,
	Goaway        = 0x7,
	Window_Update = 0x8,
	Continuation  = 0x9,
}

// Flag bits. Their meaning depends on the frame type, so they are named after
// the frames that use them.
FLAG_ACK :: 0x1
FLAG_END_STREAM :: 0x1
FLAG_END_HEADERS :: 0x4
FLAG_PADDED :: 0x8
FLAG_PRIORITY :: 0x20

Setting :: enum u16 {
	Header_Table_Size      = 0x1,
	Enable_Push            = 0x2,
	Max_Concurrent_Streams = 0x3,
	Initial_Window_Size    = 0x4,
	Max_Frame_Size         = 0x5,
	Max_Header_List_Size   = 0x6,
}

Error_Code :: enum u32 {
	No_Error            = 0x0,
	Protocol_Error      = 0x1,
	Internal_Error      = 0x2,
	Flow_Control_Error  = 0x3,
	Settings_Timeout    = 0x4,
	Stream_Closed       = 0x5,
	Frame_Size_Error    = 0x6,
	Refused_Stream      = 0x7,
	Cancel              = 0x8,
	Compression_Error   = 0x9,
	Connect_Error       = 0xa,
	Enhance_Your_Calm   = 0xb,
	Inadequate_Security = 0xc,
	Http_1_1_Required   = 0xd,
}

Frame_Header :: struct {
	length:    int,
	type:      Frame_Type,
	flags:     u8,
	stream_id: u32,
}

parse_frame_header :: proc(buf: []u8) -> (h: Frame_Header, ok: bool) {
	if len(buf) < FRAME_HEADER_SIZE {
		return {}, false
	}
	h.length = int(buf[0]) << 16 | int(buf[1]) << 8 | int(buf[2])
	h.type = Frame_Type(buf[3])
	h.flags = buf[4]
	// The top bit is reserved and must be ignored on receipt.
	h.stream_id =
		(u32(buf[5]) & 0x7f) << 24 | u32(buf[6]) << 16 | u32(buf[7]) << 8 | u32(buf[8])
	return h, true
}

write_frame_header :: proc(out: ^[dynamic]u8, length: int, type: Frame_Type, flags: u8, stream_id: u32) {
	h: [FRAME_HEADER_SIZE]u8
	put_frame_header(h[:], length, type, flags, stream_id)
	append(out, ..h[:])
}

append_u32 :: proc(out: ^[dynamic]u8, v: u32) {
	b: [4]u8
	put_u32(b[:], v)
	append(out, ..b[:])
}

// A frame header into the first FRAME_HEADER_SIZE bytes of `out`.
@(private)
put_frame_header :: proc(out: []u8, length: int, type: Frame_Type, flags: u8, stream_id: u32) {
	out[0], out[1], out[2] = u8(length >> 16), u8(length >> 8), u8(length)
	out[3], out[4] = u8(type), flags
	put_u32(out[5:], stream_id & MAX_STREAM_ID)
}

// `v` into the first four bytes of `out`, in network byte order.
@(private)
put_u32 :: proc(out: []u8, v: u32) {
	out[0], out[1], out[2], out[3] = u8(v >> 24), u8(v >> 16), u8(v >> 8), u8(v)
}

read_u32 :: proc(b: []u8) -> u32 {
	if len(b) < 4 {
		return 0
	}
	return u32(b[0]) << 24 | u32(b[1]) << 16 | u32(b[2]) << 8 | u32(b[3])
}

read_u16 :: proc(b: []u8) -> u16 {
	if len(b) < 2 {
		return 0
	}
	return dns.be16(b, 0)
}

/*
Strip padding from a DATA or HEADERS payload.

When PADDED is set the first byte is the pad length, and that many bytes are
removed from the end. A pad length that does not leave room is a connection
error (RFC 9113 section 6.1).
*/
strip_padding :: proc(payload: []u8, flags: u8) -> (out: []u8, ok: bool) {
	if flags & FLAG_PADDED == 0 {
		return payload, true
	}
	if len(payload) < 1 {
		return nil, false
	}
	pad := int(payload[0])
	if 1 + pad > len(payload) {
		return nil, false
	}
	return payload[1:len(payload) - pad], true
}

// HEADERS carries an optional 5-byte priority section before the block.
strip_priority :: proc(payload: []u8, flags: u8) -> (out: []u8, ok: bool) {
	if flags & FLAG_PRIORITY == 0 {
		return payload, true
	}
	if len(payload) < PRIORITY_SIZE {
		return nil, false
	}
	return payload[PRIORITY_SIZE:], true
}

/*
Fill `buf` from the transport, client and server alike. One whole thing off the
wire starts here: everything this package reads it reads through this, so this
is the one place that has to say so. See `IO`. With `torn`, a failure says
whether any of `buf` had been read.
*/
@(private)
io_read_exact :: proc(io: IO, buf: []u8, starts_frame := true, torn: ^bool = nil) -> bool {
	if io.begin != nil {
		io.begin(io.user, starts_frame)
	}
	got := 0
	for got < len(buf) {
		n, ok := io.read(io.user, buf[got:])
		if !ok || n <= 0 {
			if torn != nil {
				torn^ = got > 0
			}
			return false
		}
		got += n
	}
	return true
}

// One write to `c`'s transport under `c.mu`, so frames from concurrent writers
// do not interleave; see `io_write_held`.
@(private)
io_write_locked :: proc(c: ^$C, buf: []u8) -> bool {
	loop.lock(&c.mu)
	defer loop.unlock(&c.mu)
	return io_write_held(c, buf)
}

/*
One write to `c`'s transport, `c.mu` held; refused once `c.closed` is set. A
write the transport refuses sets `c.closed` and wakes every waiter on `c`: how
much of the frame went out is unknown, so nothing can be framed after it, and
the connection is dead to every stream on it.
*/
@(private)
io_write_held :: proc(c: ^$C, buf: []u8) -> bool {
	if c.closed {
		return false
	}
	if c.io.write(c.io.user, buf) {
		return true
	}
	close_locked(c)
	return false
}

// Marks `c` closed and wakes every wait on it, a client's for a stream slot too.
// Caller holds `c.mu`.
@(private)
close_locked :: proc(c: ^$C) {
	sync.atomic_store(&c.closed, true)
	loop.cond_broadcast(&c.cond)
	when C == Client {
		loop.cond_broadcast(&c.slot_cond)
	}
}

/*
The next frame off the wire, client and server alike, its payload in
`context.temp_allocator`. False once nothing more can be read; `refuse` set as well is the GOAWAY code
the caller sends before it stops. With `torn`, a read that failed is told apart
from one that failed partway through a frame, after which the next frame's
start is unknown. A payload there is no room for is
INTERNAL_ERROR: its bytes are still on the wire, and the next frame header cannot
be found without reading them.

Bounded at the frame size this end advertises, not at the receive window:
neither end sends SETTINGS_MAX_FRAME_SIZE, so the peer is held to the RFC 9113
6.5.2 default (16384), and accepting 64x that (RECV_WINDOW) would allow a frame
the peer was told to keep smaller. The window still caps the body a stream may
buffer; this caps a single frame off the wire.

A header block may not be interrupted by frames for other streams (RFC 9113
6.10): `continuation_on` is the stream whose block is open, 0 for none.

A peer that keeps the socket readable never lets the reader park, and the work
it starts on the same loop would wait behind it: counted per frame as well as
per socket call, since `IO` need not be a socket (the tests', read from memory).
See `loop.take_turn`.
*/
@(private)
read_frame :: proc(
	io: IO,
	continuation_on: u32,
	torn: ^bool = nil,
) -> (
	h: Frame_Header,
	payload: []u8,
	refuse: Maybe(Error_Code),
	ok: bool,
) {
	loop.take_turn()
	header: [FRAME_HEADER_SIZE]u8
	if !io_read_exact(io, header[:], torn = torn) {
		return
	}
	h = parse_frame_header(header[:]) or_return
	if h.length > DEFAULT_MAX_FRAME {
		return h, nil, .Frame_Size_Error, false
	}
	if h.length > 0 {
		room: bool
		payload, room = dns.alloc_slice([]u8, h.length, context.temp_allocator)
		if !room {
			return h, nil, .Internal_Error, false
		}
		if !io_read_exact(io, payload, starts_frame = false) {
			if torn != nil {
				torn^ = true
			}
			return h, nil, nil, false
		}
	}
	if continuation_on != 0 && (h.type != .Continuation || h.stream_id != continuation_on) {
		return h, nil, .Protocol_Error, false
	}
	return h, payload, nil, true
}

/*
Whether `h` may be the first frame a peer sends after its preface: RFC 9113
section 3.4 has both ends' prefaces end in a SETTINGS frame, and an invalid
preface is a connection error of type PROTOCOL_ERROR.
*/
@(private)
opens_connection :: proc(h: Frame_Header) -> bool {
	return h.type == .Settings && h.flags & FLAG_ACK == 0
}

/*
The connection error a DATA, HEADERS, PING, SETTINGS, PRIORITY, RST_STREAM or
GOAWAY frame's shape draws, checked the same by both ends ahead of what the
frame says (RFC 9113 sections 6.1 to 6.5, 6.7, 6.8).

A PRIORITY of the wrong length is a stream error in 6.3, and is made a
connection error here, which 5.4 allows ("An endpoint MAY choose to treat a
stream error as a connection error"): as a stream error it would be a reset on a
stream that may be idle, which 6.4 forbids, or one this end is still answering.
Go's frame parser does the same.
*/
@(private)
frame_shape_error :: proc(h: Frame_Header) -> (code: Error_Code, bad: bool) {
	#partial switch h.type {
	case .Data, .Headers:
		if h.stream_id == 0 {
			return .Protocol_Error, true
		}
	case .Ping:
		switch {
		case h.stream_id != 0:
			return .Protocol_Error, true
		case h.length != PING_SIZE:
			return .Frame_Size_Error, true
		}
	case .Settings:
		switch {
		case h.stream_id != 0:
			return .Protocol_Error, true
		case h.flags & FLAG_ACK != 0 && h.length != 0, h.length % SETTING_SIZE != 0:
			return .Frame_Size_Error, true
		}
	case .Priority:
		switch {
		case h.stream_id == 0:
			return .Protocol_Error, true
		case h.length != PRIORITY_SIZE:
			return .Frame_Size_Error, true
		}
	case .Rst_Stream:
		switch {
		case h.stream_id == 0:
			return .Protocol_Error, true
		case h.length != RST_STREAM_SIZE:
			return .Frame_Size_Error, true
		}
	case .Goaway:
		// RFC 9113 6.8, and 4.2 for a frame too short for its fixed fields: the
		// last stream id and the error code.
		switch {
		case h.stream_id != 0:
			return .Protocol_Error, true
		case h.length < GOAWAY_FIXED_SIZE:
			return .Frame_Size_Error, true
		}
	}
	return .No_Error, false
}

// The GOAWAY each end ends a connection with.
@(private)
end_connection :: proc {
	goaway,
	client_goaway,
}

// Which ids each end counts idle (RFC 9113 5.1), `c.mu` held.
@(private)
idle_stream :: proc {
	stream_is_idle,
	client_stream_is_idle,
}

/*
A SETTINGS frame, client and server alike; its shape is `frame_shape_error`'s.
An entry out of range ends the connection with the GOAWAY it draws (RFC 9113
6.5.2), as does one that takes a stream's window past MAX_WINDOW (6.9.2).
Otherwise the entries are applied and acknowledged.
*/
@(private)
handle_settings :: proc(c: ^$C, h: Frame_Header, payload: []u8) -> bool {
	if h.flags & FLAG_ACK != 0 {
		return true
	}
	loop.lock(&c.mu)
	code := apply_settings(c, payload)
	loop.unlock(&c.mu)
	if code != .No_Error {
		end_connection(c, code)
		return false
	}
	ack := settings_ack_frame()
	return io_write_locked(c, ack[:])
}

// `handle_settings`' entries applied to `c`, `c.mu` held: the GOAWAY code the
// first that is refused draws, `.No_Error` for none.
@(private = "file")
apply_settings :: proc(c: ^$C, payload: []u8) -> Error_Code {
	// RFC 9113 6.5.2: anything but 0 or 1 is a PROTOCOL_ERROR, and a server
	// MUST NOT send 1, which a client treats as one too. A server never
	// pushes, so a legal value changes nothing.
	MAX_PUSH :: 0 when C == Client else 1
	for i := 0; i + SETTING_SIZE <= len(payload); i += SETTING_SIZE {
		id := Setting(read_u16(payload[i:]))
		value := read_u32(payload[i + 2:])
		if code, bad := setting_error(id, value); bad {
			return code
		}
		#partial switch id {
		case .Enable_Push:
			if value > MAX_PUSH {
				return .Protocol_Error
			}
		case .Max_Frame_Size:
			c.peer_max_frame = int(value)
		case .Max_Concurrent_Streams:
			when C == Client {
				c.peer_max_streams = int(value)
				// A raised limit lets a waiting request in.
				loop.cond_broadcast(&c.slot_cond)
			}
		case .Initial_Window_Size:
			overflow := apply_initial_window(&c.peer_initial_window, value, c.streams)
			loop.cond_broadcast(&c.cond)
			if overflow {
				return .Flow_Control_Error
			}
		}
	}
	return .No_Error
}

// Whether a body of `need` bytes, after `received` bytes of DATA on its stream,
// is over what a stream may take: MAX_BODY, or half the window (`RECV_WINDOW`).
@(private)
body_oversized :: proc(need, received: int) -> bool {
	return need > MAX_BODY || received > RECV_WINDOW / 2
}

/*
The capacity to grow a body buffer of `capacity` to for `need` bytes: doubled,
but never past MAX_BODY. Left to `append`, a 65535-byte body in 16 KiB frames is
held in 112 KiB from an empty buffer and 116 KiB from a 512-byte one.
*/
@(private)
body_capacity :: proc(capacity, need: int) -> int {
	return min(max(2 * capacity, need), MAX_BODY)
}

// A PING answered with its ACK; an ACK itself needs nothing. Server and client
// alike.
@(private)
handle_ping :: proc(c: ^$C, h: Frame_Header, payload: []u8) -> bool {
	if h.flags & FLAG_ACK != 0 {
		return true
	}
	ack := ping_ack_frame(payload)
	return io_write_locked(c, ack[:])
}

// Adds `n` to `owed` and, once CREDIT_BATCH has built up, is `due` with the
// connection WINDOW_UPDATE that pays it all back. Server and client alike.
@(private)
owe_connection_credit :: proc(owed: ^int, n: int) -> (frame: [FRAME_HEADER_SIZE + WINDOW_UPDATE_SIZE]u8, due: bool) {
	owed^ += n
	if owed^ < CREDIT_BATCH {
		return {}, false
	}
	frame = window_update_frame(owed^)
	owed^ = 0
	return frame, true
}

// Owe connection-level receive window for bytes read off the wire, whatever
// became of the stream they belonged to, and hand it back once CREDIT_BATCH has
// built up (`owe_connection_credit`). Server and client alike.
@(private)
give_connection_credit :: proc(c: ^$C, n: int) -> bool {
	frame, due := owe_connection_credit(&c.credit_owed, n)
	return !due || io_write_locked(c, frame[:])
}

@(private)
rst_stream :: proc(c: ^$C, stream_id: u32, code: Error_Code) -> bool {
	frame := rst_stream_frame(stream_id, code)
	return io_write_locked(c, frame[:])
}

/*
A WINDOW_UPDATE, client and server alike: the increment goes to the
connection's window or the stream's, and wakes the writers waiting on it. One
on an idle stream is a PROTOCOL_ERROR (RFC 9113 5.1), and one that takes a
window past MAX_WINDOW a FLOW_CONTROL_ERROR (6.9.1); one on a stream already
gone changes nothing.
*/
@(private)
handle_window_update :: proc(c: ^$C, h: Frame_Header, payload: []u8) -> bool {
	increment, code, ok := window_increment(payload)
	if !ok {
		end_connection(c, code)
		return false
	}
	loop.lock(&c.mu)
	window: ^int
	if h.stream_id == 0 {
		window = &c.send_window
	} else if s, found := c.streams[h.stream_id]; found {
		window = &s.send_window
	} else if idle_stream(c, h.stream_id) {
		loop.unlock(&c.mu)
		end_connection(c, .Protocol_Error)
		return false
	}
	overflow := false
	if window != nil {
		window^ += increment
		overflow = window^ > MAX_WINDOW
	}
	loop.cond_broadcast(&c.cond)
	loop.unlock(&c.mu)
	if overflow {
		end_connection(c, .Flow_Control_Error)
		return false
	}
	return true
}

/*
A SETTINGS entry whose value is out of range for both ends: the GOAWAY code it
draws (RFC 9113 6.5.2). Enable_Push is `apply_settings`', since the rule
differs for a client and a server.
*/
@(private)
setting_error :: proc(id: Setting, value: u32) -> (code: Error_Code, bad: bool) {
	#partial switch id {
	case .Max_Frame_Size:
		if value < DEFAULT_MAX_FRAME || value > MAX_FRAME_SIZE_LIMIT {
			return .Protocol_Error, true
		}
	case .Initial_Window_Size:
		if value > MAX_WINDOW {
			return .Flow_Control_Error, true
		}
	}
	return .No_Error, false
}

/*
Apply a new SETTINGS_INITIAL_WINDOW_SIZE: it retroactively adjusts every open
stream's send window, and a stream carried past the maximum by that adjustment
is the same connection error, FLOW_CONTROL_ERROR, as one carried there by a
WINDOW_UPDATE (RFC 9113 6.9.2). `setting_error` only refuses a settings *value*
over the maximum, which does not stop an already-raised window from being nudged
over it. True on that overflow. Caller holds the lock over `streams`.
*/
@(private)
apply_initial_window :: proc(peer_initial: ^int, value: u32, streams: map[u32]^$S) -> (overflow: bool) {
	delta := int(value) - peer_initial^
	peer_initial^ = int(value)
	for _, s in streams {
		s.send_window += delta
		overflow ||= s.send_window > MAX_WINDOW
	}
	return
}

// A WINDOW_UPDATE payload's increment, or the GOAWAY code a malformed one draws
// (RFC 9113 6.9): FRAME_SIZE_ERROR for a length other than 4, PROTOCOL_ERROR for
// a zero increment. The reserved top bit is ignored.
@(private)
window_increment :: proc(payload: []u8) -> (increment: int, code: Error_Code, ok: bool) {
	if len(payload) != WINDOW_UPDATE_SIZE {
		return 0, .Frame_Size_Error, false
	}
	increment = int(read_u32(payload) & MAX_WINDOW)
	if increment == 0 {
		return 0, .Protocol_Error, false
	}
	return increment, .No_Error, true
}

/*
The header block fragment a HEADERS payload carries, padding and priority
stripped, or the GOAWAY code it draws: PROTOCOL_ERROR for padding or priority
that does not fit (RFC 9113 6.2), COMPRESSION_ERROR for a fragment already
past MAX_HEADER_LIST.
*/
@(private)
header_fragment :: proc(payload: []u8, flags: u8) -> (block: []u8, code: Error_Code, ok: bool) {
	body, pok := strip_padding(payload, flags)
	if !pok {
		return nil, .Protocol_Error, false
	}
	block, pok = strip_priority(body, flags)
	if !pok {
		return nil, .Protocol_Error, false
	}
	if len(block) > MAX_HEADER_LIST {
		return nil, .Compression_Error, false
	}
	return block, .No_Error, true
}

/*
Add a CONTINUATION frame to the header block open on `on^`, client and server
alike. `complete` once END_HEADERS closes it, which clears `on^`; `refuse` is
the GOAWAY code a frame that may not continue it draws, and INTERNAL_ERROR where
the block has no room for it: a block decoded short would leave HPACK out of
step with the peer's encoder.

RFC 9113 6.10: only behind a HEADERS without END_HEADERS, on its stream; with
no block open, `on^` is 0, which is no stream either.

Counted as well as measured. The size cap is no cap against frames that carry
nothing: an empty CONTINUATION never grows the block, so a peer sending them
holds the block open and the reader reading nine-byte frames for as long as it
likes. Nothing accrues, which is why the count is generous - a legitimate block
is MAX_HEADER_LIST at the outside and arrives in a handful of frames, so
anything near MAX_CONTINUATION_FRAMES is a peer with something else in mind.

Bounded as it accumulates, not once it is whole. Neither HEADERS nor
CONTINUATION is flow-controlled, so nothing slows a peer sending these, and
HPACK's own limit lives in `decode` - which never runs for a block whose
END_HEADERS never arrives. Without a cap here one connection can make this end
hold as much as it cares to send.
*/
@(private)
continue_header_block :: proc(
	on: ^u32,
	frames: ^int,
	block: ^[dynamic]u8,
	h: Frame_Header,
	payload: []u8,
) -> (
	complete: bool,
	refuse: Maybe(Error_Code),
) {
	if on^ == 0 || on^ != h.stream_id {
		return false, .Protocol_Error
	}
	frames^ += 1
	if frames^ > MAX_CONTINUATION_FRAMES {
		return false, .Enhance_Your_Calm
	}
	if len(block^) + len(payload) > MAX_HEADER_LIST {
		return false, .Compression_Error
	}
	if !append_whole(block, payload) {
		return false, .Internal_Error
	}
	if h.flags & FLAG_END_HEADERS == 0 {
		return false, nil
	}
	on^ = 0
	return true, nil
}

/*
The DATA payload flow control lets go now, at most `remaining`: the smaller of
the connection and stream send windows and the peer's frame size, charged to
both windows. 0 when either window is spent, and nothing is charged. Caller
holds the lock over both windows.
*/
@(private)
take_send_credit :: proc(conn_window, stream_window: ^int, peer_max_frame, remaining: int) -> (chunk: int) {
	chunk = min(conn_window^, stream_window^, peer_max_frame, remaining)
	if chunk <= 0 {
		return 0
	}
	conn_window^ -= chunk
	stream_window^ -= chunk
	return chunk
}

/*
Appends `bytes` to `out`, or leaves it as it was and returns false where it has
no room. Reserved first: an `append` whose growth is refused still copies what
fits in the room already there.
*/
@(private)
append_whole :: proc(out: ^[dynamic]u8, bytes: []u8) -> bool {
	need := len(out^) + len(bytes)
	if need > cap(out^) && reserve(out, max(need, 2 * cap(out^))) != nil {
		return false
	}
	append(out, ..bytes)
	return true
}

/*
DATA and HEADERS, the frames this end writes that carry a payload of any size,
are built whole in `allocator`, or nil where there is no room, never a short
frame. A caller resets the stream it was for rather than write nil.
*/
@(private)
build_frame :: proc(type: Frame_Type, flags: u8, stream_id: u32, payload: []u8, allocator := context.temp_allocator) -> []u8 {
	out, ok := dns.alloc_slice([]u8, FRAME_HEADER_SIZE + len(payload), allocator)
	if !ok {
		return nil
	}
	put_frame_header(out, len(payload), type, flags, stream_id)
	copy(out[FRAME_HEADER_SIZE:], payload)
	return out
}

@(private)
data_frame :: proc(stream_id: u32, chunk: []u8, end_stream: bool, allocator: runtime.Allocator) -> []u8 {
	return build_frame(.Data, u8(FLAG_END_STREAM) if end_stream else 0, stream_id, chunk, allocator = allocator)
}

// What `io_write_data_locked` made of a DATA frame.
@(private)
Data_Write :: enum u8 {
	Written,
	// No room to build the frame: nothing was written.
	No_Room,
	Failed,
}

/*
Write `chunk` as a DATA frame on `stream_id` through `io_write_locked`. The
frame is built on the heap and freed once written: a body goes out a frame at a
time, and frames left on the caller's scratch would keep it, and the pages the
answer was built in, while a peer that stops reading holds the write (#801).
*/
@(private)
io_write_data_locked :: proc(c: ^$C, stream_id: u32, chunk: []u8, end_stream: bool) -> Data_Write {
	frame := data_frame(stream_id, chunk, end_stream = end_stream, allocator = context.allocator)
	if frame == nil {
		return .No_Room
	}
	defer delete(frame)
	return .Written if io_write_locked(c, frame) else .Failed
}

@(private)
headers_frame :: proc(stream_id: u32, block: []u8, end_stream: bool, allocator := context.temp_allocator) -> []u8 {
	return build_frame(.Headers, FLAG_END_HEADERS | (u8(FLAG_END_STREAM) if end_stream else 0), stream_id, block, allocator = allocator)
}

/*
The frames that end a stream or connection, acknowledge the peer's, or return
its window: fixed in size, so built on the stack and never short of memory. One
that could not be built would leave the peer waiting on a stream, short of
window for good, or seeing the connection end with no reason given.
*/

@(private)
rst_stream_frame :: proc(stream_id: u32, code: Error_Code) -> (f: [FRAME_HEADER_SIZE + RST_STREAM_SIZE]u8) {
	put_frame_header(f[:], RST_STREAM_SIZE, .Rst_Stream, 0, stream_id)
	put_u32(f[FRAME_HEADER_SIZE:], u32(code))
	return
}

// A GOAWAY's last stream id and error code, before any debug data (RFC 9113 6.8).
GOAWAY_FIXED_SIZE :: 8
// Where a GOAWAY's error code starts, past its last stream id.
GOAWAY_CODE_AT :: 4

// An RST_STREAM's payload: its error code alone (RFC 9113 6.4).
RST_STREAM_SIZE :: 4

@(private)
goaway_frame :: proc(last_stream_id: u32, code: Error_Code) -> (f: [FRAME_HEADER_SIZE + GOAWAY_FIXED_SIZE]u8) {
	put_frame_header(f[:], GOAWAY_FIXED_SIZE, .Goaway, 0, 0)
	put_u32(f[FRAME_HEADER_SIZE:], last_stream_id & MAX_STREAM_ID)
	put_u32(f[FRAME_HEADER_SIZE + GOAWAY_CODE_AT:], u32(code))
	return
}

// `payload` is the PING's eight bytes, which the caller has checked.
@(private)
ping_ack_frame :: proc(payload: []u8) -> (f: [FRAME_HEADER_SIZE + PING_SIZE]u8) {
	put_frame_header(f[:], PING_SIZE, .Ping, FLAG_ACK, 0)
	copy(f[FRAME_HEADER_SIZE:], payload)
	return
}

@(private)
settings_ack_frame :: proc() -> (f: [FRAME_HEADER_SIZE]u8) {
	put_frame_header(f[:], 0, .Settings, FLAG_ACK, 0)
	return
}

@(private)
window_update_frame :: proc(increment: int) -> (f: [FRAME_HEADER_SIZE + WINDOW_UPDATE_SIZE]u8) {
	put_frame_header(f[:], WINDOW_UPDATE_SIZE, .Window_Update, 0, 0)
	put_u32(f[FRAME_HEADER_SIZE:], u32(increment))
	return
}

@(private)
Setting_Value :: struct {
	id:    Setting,
	value: u32,
}

// The bytes one SETTINGS entry takes (RFC 9113 6.5.1).
SETTING_SIZE :: 6
// A PRIORITY frame, and the priority section a HEADERS frame may carry.
PRIORITY_SIZE :: 5
// A PING's opaque data (RFC 9113 6.7).
PING_SIZE :: 8
// A WINDOW_UPDATE's increment (RFC 9113 6.9).
WINDOW_UPDATE_SIZE :: 4

/*
What each end opens a connection with, into `buf`: `prefix` (the client's
preface, or nothing), a SETTINGS frame of `settings`, and the WINDOW_UPDATE that
raises the connection's receive window from DEFAULT_WINDOW to RECV_WINDOW.
Returns the bytes written; `buf` has room for `len(prefix) + 2 *
FRAME_HEADER_SIZE + SETTING_SIZE * len(settings) + WINDOW_UPDATE_SIZE`.
*/
@(private)
opening_frames :: proc(buf: []u8, prefix: string, settings: []Setting_Value) -> []u8 {
	n := copy(buf, prefix)
	put_frame_header(buf[n:], SETTING_SIZE * len(settings), .Settings, 0, 0)
	n += FRAME_HEADER_SIZE
	for st in settings {
		buf[n], buf[n + 1] = u8(u16(st.id) >> 8), u8(st.id)
		put_u32(buf[n + 2:], st.value)
		n += SETTING_SIZE
	}
	put_frame_header(buf[n:], WINDOW_UPDATE_SIZE, .Window_Update, 0, 0)
	put_u32(buf[n + FRAME_HEADER_SIZE:], RECV_WINDOW - DEFAULT_WINDOW)
	return buf[:n + FRAME_HEADER_SIZE + WINDOW_UPDATE_SIZE]
}
