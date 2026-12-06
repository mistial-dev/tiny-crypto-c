// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_drbg)]

use tiny_crypto_rust::{
    drbg::{Options, PredictionResistance::Automatic},
    Entropy, EntropyError,
};

struct TestEntropy<'a>(&'a [u8]);

impl Entropy for TestEntropy<'_> {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        let (seed, remaining) = self.0.split_at_checked(output.len()).ok_or(EntropyError)?;
        output.copy_from_slice(seed);
        self.0 = remaining;
        Ok(())
    }
}

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

// COUNT = 0 from the CAVP DRBGVS pr_false response files (nonempty
// personalization and additional input). The answer is from the second generate.
macro_rules! vector {
    ($feature:literal, $test:ident, $mechanism:ident, $algorithm:ident, $instantiate:ident,
     $seed:literal, $reseed:literal, $nonce:literal, $personalization:literal,
     $reseed_input:literal, $first_input:literal, $second_input:literal, $expected:literal) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $test() {
            let seed = hex(concat!($seed, $reseed));
            let mut entropy = TestEntropy(&seed);
            let options = Options {
                nonce: &hex($nonce),
                personalization: &hex($personalization),
                ..Options::default()
            };
            let mut generator =
                tiny_crypto_rust::drbg::$mechanism::$algorithm::$instantiate(&mut entropy, options)
                    .unwrap();
            let expected = hex($expected);
            let mut output = vec![0; expected.len()];
            generator.reseed(&hex($reseed_input)).unwrap();
            generator
                .generate(&mut output, &hex($first_input), Automatic)
                .unwrap();
            generator
                .generate(&mut output, &hex($second_input), Automatic)
                .unwrap();
            assert_eq!(output, expected);
            drop(generator);
            assert!(entropy.0.is_empty());
        }
    };
}

vector!(
    "drbg-hash-sha1", hash_sha1, hash, Sha1, instantiate,
    "48a1a97ccc49d7ccf6e378a2f16b0fcd",
    "ba5da6791237243fea6050f5b99ecdf5",
    "b091d2ec12a839fe",
    "3dc16c1add9cac4ebbb0b889e43b9e12",
    "d123e38e4c97e82994a9717ac6f17c08",
    "800bed9729cfade6680dfe53ba0c1e28",
    "251e66b9e385ac1c17fb771b5dc76cf2",
    "a1b2ee86a0f1dab79383133a62279908953a1c9a987760121119cc78b8512bd537a19db973ca397add9233786d5d41fffae98059048521e25284bc6fdb97f34e6a127acd410f50682846be569e9a6bc8"
);

vector!(
    "drbg-hash-sha224", hash_sha224, hash, Sha224, instantiate,
    "184cbf7f1c462f27fc640ccf2aac1b26174ee41e42dcceaa",
    "b5eb44d3515c74d2cbd28c4ac5edb5fb95846e74e8398ce5",
    "09f9d8acd06aba74b9f849f7",
    "5a5afe330e898ca94fad05b0e6b3f8146f46c90379a0b1eb",
    "a793fefe0f2ab3e9a0d1ddbc058d78369b03597f44099a81",
    "930ef8531a344fef957660cbb401583afa0f016b7023a9db",
    "2ee03b7314fb00e1e2616799c144cd58f051cde370588d70",
    "22b856603db40f1b6d439d5b88fbe4734f7fdee15f4df47dfd418b362f23e48fef0f48f03d1a7b7b0de607c2a8288b1aaa01bc84646c322a88b2351855d7fa1b66b0b12baccbaa5ad6cc71833998f8998712bddf54ab8af329c55791b7576cf36ade4b921009ffe32a8d22ecf4747571"
);

vector!(
    "drbg-hash-sha256", hash_sha256, hash, Sha256, instantiate,
    "6c623aea73bc8a59e28c6cd9c7c7ec8ca2e75190bd5dcae5978cf0c199c23f4f",
    "9ab40164744c7d00c78b4196f6f917ec33d70030a0812cd4606c5a25387568a9",
    "e55db067a0ed537e66886b7cda02f772",
    "1e59d798810083d1ff848e90b25c9927e3dfb55a0888b0339566a9f9ca7542dc",
    "4e8bead7cbba7a7bc9ae1e1617222c4139661347599950e7225d1e2faa5d57f5",
    "dcb22a5d9f149858636f3ede2253e419816fb7b1103194451ed6a573a8fe6271",
    "8f9d5c78cdabc32e71ac3b3c49239caddf96053250f4fd92056efbd0be487d36",
    "6e98a3b1f686f6ffa79355c9d8a5ab7f93312159d52659a2298315f10007c71adabc0b5ccb4164c0949fbdb221b43acdb62bed3099596f2d7bd5d0048173dd2360a543b234ab61a441ddb9299af84ca45c6e618fd521366dbf509d4ec06174da924361d642b107e5564ac1b32340dd2f3158bf4c00bcb4dcf12c6d67af4b74ee"
);

vector!(
    "drbg-hash-sha384", hash_sha384, hash, Sha384, instantiate,
    "f411e1feeccf01c0d4bde61ca2384a2640b41e383a055b374e0acfa8170c2f28",
    "d222df563773906b875d55dc1aef90337ff59fc3ca5ed0af5e46d306d630c7e3",
    "7cf75b960dcd0a0a9d2a4e7e8d5e47d3",
    "25d6dfee3e74d3b6a9f459094203fc76e0e589fa879cc445008c80e3736fc0a9",
    "07a576624662253737789e543734d7c35ded8d74a3b53919b1c28c21a2b5ebc5",
    "2561c8591281f0682d3811387d0cdc16c137edfcc9527134212701f73550c572",
    "870441d9435f2cbf16f1168f50e32d9b8811be7adc10a5070c5eb993372c5732",
    "9107af002a8bc3e0f0394eb0db3a801ca73844db0600873d1d576ccfbdd88dfc3eaa101e52e4c4ad9958d9d0e5f1eb555cd0d93ad2745a1302dfead60c42ef28e7211740b1dc694fdf72dd066d1d66a58aceeb9a8c6a9c67a75326f97b742b85e7abdc853b01bd799bb9f3e8e6b5f2a41919543b17c0da4e4e25f04e1c2859a56466689ab85c46cb9f593abff0f058f7d26f2c09e379e5e0b6e123f24fb9bcfba9a468dcb38a9577d63251d20f09b8d2b4dad74fb52e1e8dbdde6e0436563d66"
);

vector!(
    "drbg-hash-sha512", hash_sha512, hash, Sha512, instantiate,
    "4b23595b0a3640cfabb0ec34df6a613308b0448488a5d9ff99da4278e072eb34",
    "04de4babdbe143bde99aa4452f9aa43b0a164eb927555c0496aa0fc9328a521c",
    "8e696bffd9ca3a71d2e2f05e600c8364",
    "010ba93ea68a3d4a200e5145859e299c5b5349b7645fb5bbcad687aba7d67313",
    "2b0c7c3efb36b71b917a44086d168313675b426b17c5ab3d0eb6af753f6040e0",
    "d0b7d1d12ab15d3bba8f4eba07fee0974838962b247be480683b8e3d4a91033a",
    "66c78ca12e45bdca003b49cb6440b977dd85b167e7c803890ed1a73666eaa869",
    "4008cbd8281dc82fd6c368f650ef2609bb771e80c63d478a77fa938248dcbb8b79e54ead0265f6ff1ebfafe4e387c6e27df9f03e4a5225e86a4436e56ebf03b3be2cfbcb49c89c92ec1dfa5ee445dd4f6f64e02a2423a0b18ebd02eec52f5cc21bc3565e796b3ded6552f1b5a574a201c3b11018222806f9618d23d77fd02db879cf87fe24ed7ba11b3b108b559633db1f95c5121b28011aa4dd20399bd4978e1f8b8880c333a47ff1750679bf28d329347b26d347aae90ee562ae8029579cbe0336e066d6b8ba5e0169fec804c30189a4434c1bf8a5b0a249951d3d89554da38ff0751b8b1fef9ae18a0aa2bc477736d199a06f61d400039a4cc03869bb10ca"
);

vector!(
    "drbg-hmac-sha1", hmac_sha1, hmac, Sha1, instantiate,
    "03e7b41c95818eb0b667bfa8a175a824",
    "d17e98c2e50ee0db00d25c3364451e95",
    "66a1e417a9b6b92f",
    "126dded5eb0bc81be37c10bcd9d5f793",
    "dc596d188e2343802240bc7f5cc60516",
    "14c8ec10f5bdde6b9e75898d7f9f03d0",
    "31aa842afcc1daa94098241a87d6ddfc",
    "4739b1bcf87404a2290829bd7a61f0b391a794c71c055c7cc513b28dcb5fdc88645bc9cb490f41fab134c6b33ce9336571762754343961de671b02a47960b4b4e23c5bfb87dcc19b260b3bcb921ae325"
);

vector!(
    "drbg-hmac-sha224", hmac_sha224, hmac, Sha224, instantiate,
    "96ae702af50c50c7c38818a5133938bd7ce51197fc78e218",
    "707d5813e5bf47c1b8232b44a007bf7decfef499d758ed53",
    "15b6c5a7ff9c0395d764159f",
    "e96554644097e9932585b7f4bb14d101f24c8b0376f38c05",
    "3f698a5f6f4fe67ef2ddf23bd5a67c1a2df4f3b19425fb85",
    "fe1f6a90fc0ed396bca21c0d40a1bb583eb63df78c98adac",
    "5942b56148f27dd5388f00caa47ffd4925e854237fe14454",
    "150b9260ce9aa419fe1860332ae7c9f42d9ada1649679b53f46bc9d20de3431186a54afb5df7b6269cdc05540a93fdd50a2cd3a862372d862841768df02846b057993dd6aa32f874b7220a5a1fd9cb573d720a54af5715cedfc16f0d9a467735e253b2b1a6e97421fcee1f2d670dec1a"
);

vector!(
    "drbg-hmac-sha256", hmac_sha256, hmac, Sha256, instantiate,
    "cdb0d9117cc6dbc9ef9dcb06a97579841d72dc18b2d46a1cb61e314012bdf416",
    "8ec6f7d5a8e2e88f43986f70b86e050d07c84b931bcf18e601c5a3eee3064c82",
    "d0c0d01d156016d0eb6b7e9c7c3c8da8",
    "6f0fb9eab3f9ea7ab0a719bfa879bf0aaed683307fda0c6d73ce018b6e34faaa",
    "1ab4ca9014fa98a55938316de8ba5a68c629b0741bdd058c4d70c91cda5099b3",
    "16e2d0721b58d839a122852abd3bf2c942a31c84d82fca74211871880d7162ff",
    "53686f042a7b087d5d2eca0d2a96de131f275ed7151189f7ca52deaa78b79fb2",
    "dda04a2ca7b8147af1548f5d086591ca4fd951a345ce52b3cd49d47e84aa31a183e31fbc42a1ff1d95afec7143c8008c97bc2a9c091df0a763848391f68cb4a366ad89857ac725a53b303ddea767be8dc5f605b1b95f6d24c9f06be65a973a089320b3cc42569dcfd4b92b62a993785b0301b3fc452445656fce22664827b88f"
);

vector!(
    "drbg-hmac-sha384", hmac_sha384, hmac, Sha384, instantiate,
    "c4868db5c46fde0a10008838b5be62c349209fded42fab461b01e11723c8242a",
    "d30016b5827dc2bfe4034c6654d69775fe98432b19e3da373213d939d391f54a",
    "618faba54acba1e0afd4b27cbd731ed9",
    "135132cf2b8a57554bdc13c68e90dc434353e4f65a4d5ca07c3e0a13c62e7265",
    "a0bbd02f6aa71a06d1642ca2cc7cdc5e8857e431b176bcf1ecd20f041467bd2d",
    "93ee30a9e7a0e244aa91da62f2215c7233bdfc415740d2770780cbbad61b9ba2",
    "36d922cacca00ae89db8f0c1cae5a47d2de8e61ae09357ca431c28a07907fce1",
    "2aac4cebed080c68ef0dcff348506eca568180f7370c020deda1a4c9050ce94d4db90fd827165846d6dd6cb2031eec1634b0e7f3e0e89504e34d248e23a8fb31cd32ff39a486946b2940f54c968f96cfc508cd871c84e68458ca7dccabc6dcfb1e9fbef9a47caae14c5239c28686e0fc0942b0c847c9d8d987970c1c5f5f06eaa8385575dacb1e925c0ed85e13edbb9922083f9bbbb79405411ff5dfe70615685df1f1e49867d0b6ed69afe8ac5e76ffab6ff3d71b4dae998faf8c7d5bc6ae4d"
);

vector!(
    "drbg-hmac-sha512", hmac_sha512, hmac, Sha512, instantiate,
    "da740cbc36057a8e282ae717fe7dfbb245e9e5d49908a0119c5dbcf0a1f2d5ab",
    "1d61d4d8a41c3254b92104fd555adae0569d1835bb52657ec7fbba0fe03579c5",
    "46561ff612217ba3ff91baa06d4b5440",
    "fc227293523ecb5b1e28c87863626627d958acc558a672b148ce19e2abd2dde4",
    "b9ed8e35ad018a375b61189c8d365b00507cb1b4510d21cac212356b5bbaa8b2",
    "b7998998eaf9e5d34e64ff7f03de765b31f407899d20535573e670c1b402c26a",
    "2089d49d63e0c4df58879d0cb1ba998e5b3d1a7786b785e7cf13ca5ea5e33cfd",
    "5b70f3e4da95264233efbab155b828d4e231b67cc92757feca407cc9615a660871cb07ad1a2e9a99412feda8ee34dc9c57fa08d3f8225b30d29887d20907d12330fffd14d1697ba0756d37491b0a8814106e46c8677d49d9157109c402ad0c247a2f50cd5d99e538c850b906937a05dbb8888d984bc77f6ca00b0e3bc97b16d6d25814a54aa12143afddd8b2263690565d545f4137e593bb3ca88a37b0aadf79726b95c61906257e6dc47acd5b6b7e4b534243b13c16ad5a0a1163c0099fce43f428cd27c3e6463cf5e9a9621f4b3d0b3d4654316f4707675df39278d5783823049477dcce8c57fdbd576711c91301e9bd6bb0d3e72dc46d480ed8f61fd63811"
);

#[cfg(tc_capability = "drbg-hash-sha256")]
#[test]
fn reseed_retries_and_request_bounds() {
    use core::num::NonZeroU64;
    use tiny_crypto_rust::{
        drbg::{hash::Sha256, PredictionResistance::Required, MAX_REQUEST_BYTES},
        Error,
    };

    struct FailOnce {
        inner: TestEntropy<'static>,
        calls: usize,
    }

    impl Entropy for FailOnce {
        fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
            self.calls += 1;
            if self.calls == 4 {
                return Err(EntropyError);
            }
            self.inner.fill(output)
        }
    }

    let mut entropy = FailOnce {
        inner: TestEntropy(&[0x5a; 128]),
        calls: 0,
    };
    let mut generator = Sha256::instantiate(
        &mut entropy,
        Options {
            nonce: &[0x21; 16],
            reseed_interval: NonZeroU64::new(1),
            prediction_resistance: true,
            ..Options::default()
        },
    )
    .unwrap();

    let mut oversized = vec![0x55; MAX_REQUEST_BYTES + 1];
    assert_eq!(
        generator.generate(&mut oversized, &[], Automatic),
        Err(Error::Limit)
    );
    assert!(oversized.iter().all(|&byte| byte == 0x55));

    let mut output = [0; 48];
    generator.generate(&mut output, &[], Automatic).unwrap();
    generator
        .generate(&mut output, b"interval reached", Automatic)
        .unwrap();
    generator
        .generate(&mut output, b"fresh entropy", Required)
        .unwrap();
    output.fill(0x55);
    assert_eq!(
        generator.generate(&mut output, &[], Required),
        Err(Error::Entropy)
    );
    assert_eq!(output, [0; 48]);
    generator.generate(&mut output, &[], Automatic).unwrap();
    assert_ne!(output, [0; 48]);
    assert_eq!(generator.reseed(&[]), Err(Error::Entropy));
}

#[cfg(all(
    tc_capability = "drbg-hash-sha256",
    tc_capability = "drbg-hmac-sha384",
    not(tc_capability = "drbg-hash-sha384"),
    not(tc_capability = "drbg-hmac-sha256")
))]
#[test]
fn a_selected_digest_stays_private_to_its_mechanism() {
    use core::{ffi::c_void, mem::MaybeUninit};
    use tiny_crypto_c_sys as sys;

    unsafe extern "C" fn reject_entropy(
        _context: *mut c_void,
        _output: *mut u8,
        _length: usize,
    ) -> sys::TC_status {
        sys::TC_result_TC_RESULT_ENTROPY
    }

    let mut state = MaybeUninit::zeroed();
    let empty = || sys::TC_bytes {
        data: core::ptr::null(),
        length: 0,
    };
    for (mechanism, hash) in [
        (
            sys::TC_DRBG_mechanism_TC_DRBG_HASH,
            sys::TC_hash_algorithm_TC_HASH_SHA384,
        ),
        (
            sys::TC_DRBG_mechanism_TC_DRBG_HMAC,
            sys::TC_hash_algorithm_TC_HASH_SHA256,
        ),
    ] {
        let config = sys::TC_DRBG_config {
            mechanism,
            hash,
            aes_key_bytes: 0,
            derivation_function: 0,
            prediction_resistance: 0,
            entropy_bytes: 0,
            reseed_interval: 0,
        };
        let entropy = sys::TC_random_source {
            fill: Some(reject_entropy),
            context: core::ptr::null_mut(),
        };
        let result = unsafe {
            sys::TC_DRBG_instantiate(state.as_mut_ptr(), &config, entropy, empty(), empty())
        };
        assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
    }
}

vector!(
    "drbg-ctr-aes128-df", ctr_aes128_df, ctr, Aes128, instantiate_with_df,
    "e14ed7064a97814dd326b9a05bc44543",
    "7ec4ac660fa0bbfa66ac3802e511901f",
    "876240c1f7de3dba",
    "26ccf56848a048721d0aad87d6fc65f0",
    "8835d28e7f85a4e95087bdd1bb7ad57e",
    "2a9bd50bbb20fefe24649f5f80eede66",
    "f7ce3d5c6c381e56b25410c6909c1074",
    "d2f3130d309bed1da65545b9d793e035fd2564303d1fdcfb6c7fee019500d9f5d434fab2d3c8d15e39a25f965aaa804c7141407e90c4a86a6c8d303ce83bfb34"
);

vector!(
    "drbg-ctr-aes128-no-df", ctr_aes128_no_df, ctr, Aes128, instantiate_without_df,
    "289e5c8283cbd7dbe707255cb3cf2907d8a5ce5b347314966f9b2bebb1a1e200",
    "98c522028f36fc6b85a8f3c003efd4b130dd90180ec81cf7c67d4c53d10f0022",
    "",
    "7f7b59f23510b976fe155d047525c94e2dacb30d77ac8b09281544dd815d5293",
    "f7a0378328d939f0f8521e39409d7175d87319c7597a9050414f7adc392a328d",
    "19c286f5b36194d1cc62c0188140bc9d61d2a9c5d88bb5aebc224bfb04dfca83",
    "820650c3201d347f5b20d3d25d1c8c7bef4d9f66a5a04c7dd9d669e95182a0c4",
    "79a79d44edada58e3fc12a4e36ae900eeace290265f01262f40f2958a70dcbd4d4185f708c088ede7ff8c8375f44f4012f2512d38328a5df171a17029d90f185"
);

vector!(
    "drbg-ctr-aes192-df", ctr_aes192_df, ctr, Aes192, instantiate_with_df,
    "c4b1e6a99587eacd7ec8517f40f9433ca432cea8686433f0",
    "2229144c1b4efb79ab5fe079cda26bc33acbb2a0a87f642c",
    "d03a29e548e58ca7cbf0ac707b1464e3",
    "0daaead21779b2a428d2b7fb12d9ab8316899edbe26b5460de1549c99e4781c9",
    "f116a683ca485fda846a598b8d9b079e78c2828286ad530bf01f693cc8af9f84",
    "7c89de353298935bd26aa18517355313df0630da5f45ea0240e809179363080b",
    "e978b8fe56afc908bed129a46d57a8698d66034d4dbcc7aba3a33d5796fb7559",
    "8ce7e9589c2975fd6989a450aa65da9114e515777c97351da037ccb72d4987eb69c680411724ed602e6ac76cd2d085725616c92777a4664d43a59c3ae9946134"
);

vector!(
    "drbg-ctr-aes192-no-df", ctr_aes192_no_df, ctr, Aes192, instantiate_without_df,
    "4b58271b116237eedd4e9ff9360382a59f3e2a173d860f2bbd8b2bace142b2395c67cf5a513f06f3",
    "1867f371a345eef98b2d70fc1960397892645b7b29a4ead252e8835e0b600618a9bd6ff99785d890",
    "",
    "cf76c16cd5d270707ea9acc39744db69bfac63e566256fd6917bf9819679840f3fea2aa535d8df01",
    "6d44839aff8b7165deebd489ad088ecb7dcec11c32b1e747dba8f0e8a0b89f74a84ea8a05586fe9e",
    "42248fce0994e0e63504209d629a6943eb3e2ad512f03f79cbd5102928392bce1cacbba056ac6ca9",
    "bd529b600273329423a58d6f8a12be0f17989a02e73e347bc7d49d9169337a6cff7c07e8a807a80a",
    "02486d32cd55954f406ba55705f1460d384439592dede81a84fda221fd45c0d651d67ec4a81a8b404151a643f331ad051cb004352289de37bca71e8cc0a6aeab"
);

vector!(
    "drbg-ctr-aes256-df", ctr_aes256_df, ctr, Aes256, instantiate_with_df,
    "174b46250051a9e3d80c56ae7163dafe7e54481a56cafd3b8625f99bbb29c442",
    "e88be1967c5503f65d23867bbc891bd679db03b4878663f6c877592df25f0d9a",
    "98ffd99c466e0e94a45da7e0e82dbc6b",
    "7095268e99938b3e042734b9176c9aa051f00a5f8d2a89ada214b89beef18ebf",
    "cdf6ad549e45b6aa5cd67d024931c33cd133d52d5ae500c3015020beb30da063",
    "c7228e90c62f896a09e11684530102f926ec90a3255f6c21b857883c75800143",
    "76a94f224178fe4cbf9e2b8acc53c9dc3e50bb613aac8936601453cda3293b17",
    "1a6d8dbd642076d13916e5e23038b60b26061f13dd4e006277e0268698ffb2c87e453bae1251631ac90c701a9849d933995e8b0221fe9aca1985c546c2079027"
);

vector!(
    "drbg-ctr-aes256-no-df", ctr_aes256_no_df, ctr, Aes256, instantiate_without_df,
    "ae7ebe062971f5eb32e5b21444750785de816595ad2cbe80a209c8f8ab04b5468166de8c6ae522d8f10b56386a3b424f",
    "a42407931bfeca70e6ee5dd197021a129525051c07468e8b25587c5ad50abe9204e882fe847b8fd47cf7b4360e5aa034",
    "",
    "55860dae57fcac297087c137efb796878a75868f6e7681114e9b73ed0c67e3c62bfc9f5d77e8caa59bcdb223f4ffd247",
    "ee4c88d1eb05f4853663eada501d2fc4b4984b283a88db579af2113031e03d9bc570de943dd168918f3ba8065581fea7",
    "4b4b03ef19b0f259dca2b3ee3ae4cd86c3895a784b3d8eee043a2003c08289f8fffdad141e6b1ab2174d8d5d79c1e581",
    "3062b33f116b46e20fe3c354726ae9b2a3a4c51922c8107863cb86f1f0bdad7554075659d91c371e2b11b1e8106a1ed5",
    "0d270518baeafac160ff1cb28c11ef68712c764c0c01674e6c9ca2cc9c7e0e8accfd3c753635ee070081eee7628af6187fbc2854b3c204461a796cf3f3fcb092"
);

#[cfg(all(
    tc_capability = "drbg-ctr-aes128-no-df",
    tc_capability = "drbg-ctr-aes256-df",
    not(tc_capability = "drbg-ctr-aes128-df"),
    not(tc_capability = "drbg-ctr-aes256-no-df")
))]
#[test]
fn derivation_mode_and_width_do_not_cross() {
    use core::{ffi::c_void, mem::MaybeUninit};
    use tiny_crypto_c_sys as sys;

    unsafe extern "C" fn reject_entropy(
        _context: *mut c_void,
        _output: *mut u8,
        _length: usize,
    ) -> sys::TC_status {
        sys::TC_result_TC_RESULT_ENTROPY
    }

    let mut state = MaybeUninit::zeroed();
    let empty = || sys::TC_bytes {
        data: core::ptr::null(),
        length: 0,
    };
    for (aes_key_bytes, derivation_function) in [(16, 1), (32, 0)] {
        let config = sys::TC_DRBG_config {
            mechanism: sys::TC_DRBG_mechanism_TC_DRBG_CTR,
            hash: sys::TC_hash_algorithm_TC_HASH_UNKNOWN,
            aes_key_bytes,
            derivation_function,
            prediction_resistance: 0,
            entropy_bytes: 0,
            reseed_interval: 0,
        };
        let entropy = sys::TC_random_source {
            fill: Some(reject_entropy),
            context: core::ptr::null_mut(),
        };
        let result = unsafe {
            sys::TC_DRBG_instantiate(state.as_mut_ptr(), &config, entropy, empty(), empty())
        };
        assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
    }
}
