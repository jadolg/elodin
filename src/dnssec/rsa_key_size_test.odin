package dnssec

import "core:testing"
import "elodin:testkit"

/*
RSA keys outside the sizes RFC 3110 section 3 and RFC 5702 section 2 allow, or
dearer to verify with than any DNSSEC key needs to be. Issue #793.

Each vector is a genuine signature over `SIGNED_DATA`, RSA/SHA-512 where its
name says so and RSA/SHA-256 otherwise, made with
plain integer arithmetic outside this implementation and checked there before
being written down, so a refusal is the key's shape and not the signature.
*/

@(private = "file")
WIDE_EXPONENT_KEY ::
	"00018001dbe31006678d58e7e38c60b54ba0b0db6f50bd20ab1c85f91177495eee4251277ef8564f27840444ca15ade8" +
	"dee088333a8163a944fa5ea8cc63e03fa893a0337c628163d40aac2fcea4134fff03dae255e84518f4c8e6ab09505869" +
	"b9f411068088f3a7d214511a3dae05d17b85e6e2f3449a298031ddc2e2913f02a16f21e3f218cd8efb770aaab3e57e97" +
	"63fb8cd4321ecd4a4dde1782febfa70f71edef3cfcfc971719c90882913ad506c120076eed932a6835884e8d6d5bf0c0" +
	"b9a130f40a609bcf08c9c771ccac4aaf9baf81ad0737167f86581992ac475e050927eb8546447deb04620c5d17618cae" +
	"8430a0dd859c0359c53b1b4c5ad22268674154d443b958f930a0af5024187bfc92dcbdc746f8388af1a0c50b8fc2c065" +
	"0a2cdba7b2383718d1519b128003d960a9ea94c93e7cca580c6a367beb1ac1fb66af06d88b4e3e711e071d33af3e578e" +
	"c9c90b53d7210eb70ec7b8713190358705ef443aead7b1e56617a04acde0028bef53f54e3bf2006be0e27ee156208cde" +
	"8bff65c56108a1c1160f09c2ff92478fc4c476735874c1dbe7aa11ff2fc65638807ba13f77ab96c5fc79f577bf6ffebc" +
	"279191b6e1940a1de0e8e2d45fe4f24cbd70754fa408174f308de2a40f7da32706a4b9e38b588639a84304be646b0f24" +
	"0022a31178ec52a9b0ba774406b0abab3a44379942a8adda2f285d700cfea6520e87582ae86f3b7bc22f16786de89ddc" +
	"edbd73592a35099ff3ff857661ca8731eb1681fac1bc89a01ccfd4cf7d84a5d739300d80cfe9df4e921fdc54d982dfa9" +
	"9d0149194f4324f2d2ffb8d193ba066801d8dc790487d79705f33e39370054abd8edbbea74276f41ad9f363dfefd19ac" +
	"408fed7f850d00ec2f138582e99514695bc8394c84bdcd511ea73ebd3672913a80d6595c48e7bb86b7be0368c2ab1058" +
	"6873fd77ec141ea0e333cdfb2a84be337c4fd388f59a2c4322fc80e1ca483d202d3599ceddfda6dc82f8df6f2370a282" +
	"d3f14bf05893306b9d20dda0f6b11dc776e5ca5990ee6975d5297275c6e9c8b64d2851ea8740d983ade6c75355cacd84" +
	"be573f"

@(private = "file")
WIDE_EXPONENT_SIG ::
	"7da83ded1617b9a2c8d3d41e62b457a38946eac7bf2cad0a412f59d0174cc1a06535a19cb5f62e9b45e7d391ff79c89e" +
	"c5530c073712215e63c481e8cca62285e282cf640a529c09e101cfdf7ebc7cc1cd012e2169129306578257bde0fd22ea" +
	"9879f36e3ef9b0e9df0dd18577550c1d856e298670eb74400dd72d865315fe09b30224385d15d9546e8e8061993bc48c" +
	"87fab4fb07ff3a0f9f03b770f6bc0aa8d9db3e513f699dd8a84873254c0373be8801a09c33e6446d4f5ce60fedf891ee" +
	"083603d283f8901fcc5594445d902d35d731c8f683c9f6918949fc94578838413ca808c9caa5d8a71b9dcf55355e8696" +
	"7aa3371f17a10fe49a9d8f422e26ba3cfa9a70684b4c41b4dfd1f28a0d9347366ffb70add178533deb4861fe10222d5c" +
	"21a36afa09f777b869892e6f2985ae4adc97e6a0893e65706146451285f92d2dc11d4b70b1ea8fec3d24b2670a214c18" +
	"0416bdad58d00bc7778c54fa489add927a830a68c9525b6314be4bf06cccb0ffe31528e227bd96467c5259e4c46d4890"

@(private = "file")
WIDE_MODULUS_KEY ::
	"03010001e2613aec56a025923bfe1087e8d11adedac518b35a1ceb0f4e849d20f2ea7b8e0f30a3c5ec4053fcfe33d013" +
	"43f960f9c31da40f5134e83101bbce0342bcd846f7695bb6e39ba11f21eda294426e205097e56863aa559c8cc7b07b08" +
	"89a32ca2b451f7cf3c891d33a9b380662873f8c903522b1243d2ac9d5df08ef6a99c80511786119fedc710113b0b44e0" +
	"a36ecf9c52c5b42dd83944b101730816eb886bad8ea7138cd4b127d4366f21fb83a191a30ab4535665bff9e4148b2b77" +
	"b03a9117275543707eae0bfab3238926117a00d9206a8b0342d23e65bb34124cd339b97b56348c893f55d44c112b357d" +
	"79164f6bd2103a85b235b9ba9742a30bdceddf137e83699518ae30469f90f8a14b8d86be8d421e8b4d1b87914888b611" +
	"a0fa624aa8281693916be144bf97c1d4f80f4d3dd7ad56766c01c1e76ece3ca17998a72789b5f587a916d01f82a3e4bb" +
	"7b8a00bdd68b482a9257505022adb303767afd06384afc038a53adc1e403f1924e3c253f26a868fa0529e0694305d863" +
	"c821eafda73b5d5538011d68e909f3703b9e68e699e5ae2f49238a7c236b21368db57de93d30cb8d780d8c3dfa6a4c8b" +
	"2d7c3a610046dcebfb8d3a77f9e4d89aa683d395d1e2a49c95d05529f3468b93e0e46645f2f7d4771c25045ed66da4d6" +
	"31b455857513305b805c780f070a4b1e31eff52cf793414f7845f524a27e7988b444ac70e5"

@(private = "file")
WIDE_MODULUS_SIG ::
	"9c089cac1885e7a9a82698242cfe4766e060a0b8bf78a34dfd09219971dec9b338ff18b80af7c03d65c66a5669397a9c" +
	"11a2a15d8336988acc9c414daf106e736b80666dc3d70c812b686f8cac1eb4050d4810b455de57feeecf02f5994bf8a2" +
	"40dac5eb7a5139ac89db94f6bcaa410bf21fe6ba669796c9dcef108a83b0134c3655b637b987dd579a149880b3142e71" +
	"5680ee4c866e3b2a3fecf0c9df749f04458c4c75fa3e316bb80c7c8e346b6920c0d51658da7c5cc45df3035f73bb71f1" +
	"499e98bc142a12e6380c559f79eae967cf17c49254a54df74f7e0e85853991ef5b76e7899ab4840493cbb1bb15ab248d" +
	"3dfa0d02313d1cfaafc1735237391abb35564c019f8dd130582af346bbd986c3dfb1acacf1ccc9725bf9d272ad1a60d6" +
	"fb30e1afd28a6cf0482aec4a5c43d526ef64a933015521fc1966fc2e78e470ba689f8799730df7dde6ab587d5263f76d" +
	"1dddaa0f3e3d3e67de77e2b47eb6a28e507216b1fb1ffdd1d6033fc1b1a3f53ce2f950c63eb3eb02405a569df83b984d" +
	"64627de653852ccaf89728a2941a4508a9c187e9f367bdb1625190cadab462faab40126413c61976bca7ce98d215ec98" +
	"a1f481371cf4e8d754af91254e5be4916aeeb5a3f949023f1156ae9f28afe19f697a92c3faf7abb1d61741800d52e7db" +
	"eea551f7d971e21cf9b825cf64105a32b0e3730315d0fc5d3dcfd8b719d5828554"

@(private = "file")
WIDEST_ALLOWED_KEY ::
	"050100000001de0c6f0683b23c64a6c15f11a5604007f0a216d4c676dad0c1f0f1e5cf8a66038f0d88a474b5732366ed" +
	"fbbe574483101af997d4f73889ee40f8f2a05697593576e4d2bf6a7e150039a5ebeb69c03d395b19c676d3f7ec35b804" +
	"9ee1a004375a2ef38d456a0099b7a87ba94ac171e4e6bd8308d7d9a00e256dd000edecbdb5192bf1df0101d8ad674699" +
	"f04bd638ec5cf1f0353ea33c2911568723c5f07e203f2e33e823d7c3c1827193cff3c34afb4fd14859fb2438def8a499" +
	"c28c0855aa0e4fd9d85bbd2bc4299e191cf4c6d3918919ac2fcb28890de3c94cc5be9d8fec9793c739c04f4b8b26e416" +
	"6bc14008d0ec661039c7c417fc7fefc8107eea59677fd0b27bdbdcae5011187f0ae649c9e9a94d4a40b9e33da95818af" +
	"e24f313d75f6d76fa43421fed00ed1cd239ab262ccb146ca661798965413569d090fafebe62eb57f587298dfe7cb043b" +
	"045039d48438a49b974157400c7c64711a44e2a64b6f38b50fcc02b03f9ef2e856c82f959a9be637a27f1ec1f93dc755" +
	"1a2387d1149c296c576859c8875372bc8748fed92a3b23eb7c0baa23bfb8835a6a40c6861b8d3bea016bbadc0e5d5cfa" +
	"59cb1fa09fc60df61b7aa3404c144669bfa0cf97eb4547177a312fb6cdc2b019d23299137d79f63a708368281f3fdf0d" +
	"01ff8d987d915676e4ce19d0d0979d73c2ab87f86c172b039b42d355292d409ee7c36c92e199"

@(private = "file")
WIDEST_ALLOWED_SIG ::
	"d10fb474ca0a30978746dfedf3befb6fd3281f165d73d04bf664afbdd0550a481afd80c0c724629faea6574f4f577405" +
	"f32fa55d08349f4993c1ee775b5aee9797f1aa4da274b687b0b21cedf7eb452ee2d4d49369ef24fdde685f41b008d2c7" +
	"6046721a8c8e76565b036f343e22198cdbaa0753c42ea4348149018658bc21fdd90e4092c94a6c57c9b4d03ef30f2786" +
	"73c0b5f77d9d1bef87c27a28b64d8786b4b16acd53f7490bad759fc6387bc6054b83fb3592d5f54de36274935fbbd77d" +
	"8b1dca36a9a1161d4ae85d2d9c2563e2f3ae3a3d6f99e5e747a117249ca1e4c971b17dd68c835f0975da97ef493c8f1f" +
	"04e2a90d1d3bdf80ce1cb92fd2af3635da561f1219dd4c72215c6b32433ae997251469aee34791c8317ac85661d95193" +
	"bb89808767d121f58eb0698cf4830778e43e96e34bb8d986780862b4f4413b00242f8c2a51433bac66fd2535cff6c943" +
	"b507449e6d251f7e00b1283ed56db68a866157b8aa86074235e21af4ab8ed4873671c665ff1f3d8cea288d676fecce0e" +
	"5569aa68bd7edd6662bfb8e973dcac8d1a73c61b717a32223a7627b6f7932f6581af7dace7d37af1d8daa2d6a0cfc2dc" +
	"0d03efa326de05c2726c999e8887540b61f7f5de4f3bbde5b4aebb084cff176bac8e2eacd30e1828af088263759f7dff" +
	"555e9acad1f727e0a633ac6d22b668908507a2bdf8fec1fba43056304aed4dc1"

@(private = "file")
NARROW_MODULUS_KEY ::
	"03010001ec61195c27f581d725ba55b1fe645a29df3f0683da7861dd734807cfa8733f6126840aea20f8ab93f687c659" +
	"3cfacebe070b799d1d73470417761731f3c2bb"

@(private = "file")
NARROW_MODULUS_SIG ::
	"8e318b71d7b155cf0fe0d21072b1cae0f1c1a86fd1c82b27cd6ba5f5ba641a3bd4b18b5b952767a9ea6ae833eb86828c" +
	"a510fff47cd72832e2390d3cefeef5"

@(private = "file")
NARROWEST_ALLOWED_KEY ::
	"03010001e071604bc008a898ae90d139cb6f75b941ac71642dca6bc0b1b69e6aeae6720b48bb81d77e9465be6f7da92c" +
	"9016ad806c16e2a4822eef91f097469430eff4bb"

@(private = "file")
NARROWEST_ALLOWED_SIG ::
	"e00b7ee2859ea160ec5f8c2477afc72c44ec029bdb0f3512ab0eae05486ee3f124ba9d7d0f9d8058130ba7eaccad6ec9" +
	"a75b1941586c2aeb24b34267aa5503fb"

@(private = "file")
NARROW_SHA512_MODULUS_KEY ::
	"03010001a6046ee9f2dfa561c9242ea2a420cf9c79c2a43519fb5982035f3968d1312fdf64d41260e43f04fcd44ad3b7" +
	"735767b730b2eee9821aee3c147ef9df40aff7f3c14d1c31eca3173ccdae2ab6b34c8775ebba5a570c333d7663d4f496" +
	"893becfff8fd6fdacff6a3eda12f12336cc4ed1e52db7223eab10c5c0f19168a099385"

@(private = "file")
NARROW_SHA512_MODULUS_SIG ::
	"8e1332606a6fe48249afa1bbedbf664565851b3a0b3cbdf7a8278ff326693892ba8a0b24c0cf356f572ef627bd7d549e" +
	"749f42922a02c148fad3788a75b960538639918afcc95b26612160bdc38a2525f9e2e5fee84f0d062a02459e038d1756" +
	"1cacec0f9933e80d12ea43a44d73b76ecc8412f299651a17b4f06b0ea6abd1"

@(private = "file")
NARROWEST_SHA512_ALLOWED_KEY ::
	"03010001de461bba853db4b8527b19bfcb6c23acc0bb3e61e44cc0a88f26582c8d908c3ff3aaa7c0cebffc730961ca2c" +
	"b16454b632dc09d772826a4dd49add55c12dda8c3ea544f3cb325cb4ee191ebcb273ea43c479a70ffa946a4c7c083d49" +
	"dfa87645c151ce6f02257c1bfaeacdc315143c26c8a7bfebe4c86882e3ceb68dc622159d"

@(private = "file")
NARROWEST_SHA512_ALLOWED_SIG ::
	"a114cd09891656ca3da49d5b4b32d0d06b4786e9cbb4258fa6eeeebe30d266035fd25321b3a5b75bf7fc8fc39652a273" +
	"648d93751a47e1efafabd9dbd6f2f7331cbc5ec14facec0014b905ebd7d9710ac4781e155090ac9d827e0e373e45a7e1" +
	"34d978fa0ac731e7534bc1e47b536e481b8f6be8156bced1c665ce1b4bea3ece"

@(test)
test_an_rsa_key_dearer_than_the_limits_is_refused :: proc(t: ^testing.T) {
	// A 3072-bit modulus with a 384-byte exponent: a full-width exponentiation
	// per signature where e = 65537 takes seventeen multiplications.
	testing.expect_value(t, check_vector(WIDE_EXPONENT_KEY, WIDE_EXPONENT_SIG), Verify_Result.Bad)
	// A 4104-bit modulus, past RFC 3110 section 3's 4096.
	testing.expect_value(t, check_vector(WIDE_MODULUS_KEY, WIDE_MODULUS_SIG), Verify_Result.Bad)
	// The widest key still taken: a 4096-bit modulus with e = 2^32 + 1.
	testing.expect_value(t, check_vector(WIDEST_ALLOWED_KEY, WIDEST_ALLOWED_SIG), Verify_Result.Ok)
	free_all(context.temp_allocator)
}

@(test)
test_an_rsa_key_narrower_than_the_rfcs_allow_is_refused :: proc(t: ^testing.T) {
	// RFC 3110 section 3 and RFC 5702 section 2.1: at least 512 bits.
	testing.expect_value(t, check_vector(NARROW_MODULUS_KEY, NARROW_MODULUS_SIG), Verify_Result.Bad)
	testing.expect_value(t, check_vector(NARROWEST_ALLOWED_KEY, NARROWEST_ALLOWED_SIG), Verify_Result.Ok)
	// RFC 5702 section 2.2: at least 1024 bits for RSA/SHA-512.
	testing.expect_value(t, check_vector(NARROW_SHA512_MODULUS_KEY, NARROW_SHA512_MODULUS_SIG, ALG_RSASHA512), Verify_Result.Bad)
	testing.expect_value(t, check_vector(NARROWEST_SHA512_ALLOWED_KEY, NARROWEST_SHA512_ALLOWED_SIG, ALG_RSASHA512), Verify_Result.Ok)
	free_all(context.temp_allocator)
}

@(private = "file")
check_vector :: proc(key, sig: string, algorithm: u8 = ALG_RSASHA256) -> Verify_Result {
	return verify_signature(algorithm, testkit.unhex(key), testkit.unhex(sig), testkit.unhex(SIGNED_DATA), context.temp_allocator)
}

// An RFC 3110 key with the exponent `exponent` and a modulus of `modulus_bytes`
// bytes, `top` then 0xff; the one- or three-byte length form as the exponent needs.
@(private = "file")
rsa_key_of :: proc(exponent: []u8, modulus_bytes: int, top: u8) -> []u8 {
	key := make([dynamic]u8, 0, 3 + len(exponent) + modulus_bytes, context.temp_allocator)
	if len(exponent) > 255 {
		append(&key, 0, u8(len(exponent) >> 8), u8(len(exponent)))
	} else {
		append(&key, u8(len(exponent)))
	}
	append(&key, ..exponent)
	append(&key, top)
	for _ in 1 ..< modulus_bytes {
		append(&key, 0xff)
	}
	return key[:]
}

@(test)
test_rsa_spki_bounds_the_exponent_and_the_modulus :: proc(t: ^testing.T) {
	F4 := []u8{0x01, 0x00, 0x01}
	F5 := []u8{0x01, 0x00, 0x00, 0x00, 0x01}
	Row :: struct {
		name:     string,
		exponent: []u8,
		modulus:  int,
		top:      u8,
		wraps:    bool,
	}
	rows := []Row {
		{name = "e = 65537, widest modulus", exponent = F4, modulus = MAX_MODULUS_BYTES, top = 0xff, wraps = true},
		{name = "512-bit modulus", exponent = F4, modulus = MIN_MODULUS_BITS / 8, top = 0x80, wraps = true},
		{name = "511-bit modulus", exponent = F4, modulus = MIN_MODULUS_BITS / 8, top = 0x7f, wraps = false},
		// As many bytes as the floor, the first of them zero.
		{name = "a zero byte in front of a 504-bit modulus", exponent = F4, modulus = MIN_MODULUS_BITS / 8, top = 0x00, wraps = false},
		{name = "e = 65537, a byte past the widest modulus", exponent = F4, modulus = MAX_MODULUS_BYTES + 1, top = 0xff, wraps = false},
		{name = "e = 2^32 + 1, the largest exponent", exponent = F5, modulus = 256, top = 0xff, wraps = true},
		{name = "e = 2^32 + 3", exponent = {0x01, 0x00, 0x00, 0x00, 0x03}, modulus = 256, top = 0xff, wraps = false},
		// Small in value, but longer than any exponent within the bound is.
		{name = "e = 65537 in six bytes", exponent = {0, 0, 0, 0x01, 0x00, 0x01}, modulus = 256, top = 0xff, wraps = false},
	}
	for row in rows {
		_, wraps := rsa_spki(rsa_key_of(row.exponent, row.modulus, row.top), context.temp_allocator)
		testing.expectf(t, wraps == row.wraps, "%s: wrapped %v, want %v", row.name, wraps, row.wraps)
	}
	free_all(context.temp_allocator)
}
