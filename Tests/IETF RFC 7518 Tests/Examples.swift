import IETF_RFC_7518

enum Examples {

    static let secret =
        #"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9"#
        + #"CAow"}"#

    static let rsa =
        #"{"kty":"RSA","n":"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPM"#
        + #"EzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5"#
        + #"rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-D"#
        + #"WNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ","e":"AQAB","d":"Eq5xpGnNCivDflJsRQBXHx"#
        + #"1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0BkTGoV"#
        + #"En2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlBjudU2"#
        + #"QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLhBOneufuBiB4cS98l2SR_RQyGWSeWjncz"#
        + #"T0QU91p1DhOVRuOopznQ","p":"4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3K"#
        + #"hooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc","#
        + #""q":"uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_Y"#
        + #"wD66t62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc","dp":"BwKfV3Akq5_MFZDF"#
        + #"ZCnW-wzl-CCo83WoZvnLQwCTeDv8uzluRSnm71I3QCLdhrqE2e9YkxvuxdBfpT_PI7Yz-FOKnu1R6HsJeDCjn12Sk3vmAktV2zb3"#
        + #"4MCdy7cpdTh_YVr7tss2u6vneTwrA86rZtu5Mbr1C1XsmvkxHQAdYo0","dq":"h_96-mK1R_7glhsum81dZxjTnYynPbZpHziZj"#
        + #"eeHcXYsXaaMwkOlODsWa7I9xXDoRwbKgB719rrmI2oKr6N3Do9U0ajaHF-NKJnwgjMd2w9cjz3_-kyNlxAr2v4IKhGNpmM5iIgOS"#
        + #"1VZnOZ68m6_pbLBSp3nssTdlqvd0tIiTHU","qi":"IYd7DHOhrWvxkwPQsRM2tOgrjbcrfvtQJipd-DlcxyVuuM9sQLdgjVk2oy"#
        + #"26F0EmpScGLq2MowX7fhd_QJQ3ydy5cY7YIBi87w93IKLEdfnbJtoOPLUW0ITrJReOgo1cq9SbsxYawBgfp_gh6A5603k2-ZQwVK"#
        + #"0JKSHuLFkuQ3U"}"#

    static let modulus =
        #"{"kty":"RSA","n":"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPM"#
        + #"EzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5"#
        + #"rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-D"#
        + #"WNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ","e":"AQAB"}"#

    static let curve =
        #"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue6"#
        + #"59LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}"#

    static let p384 =
        #"{"kty":"EC","crv":"P-384","x":"7DpOQVtOGaRWhhgCn0J_pdqai8SukuAuBqrlKGswDGTe-PDqkFWGYGSiVFFUgLwT","y""#
        + #":"gBXZty19VyROqO-awMYhiWcIpZNn-d-59UyoSz8cnbEoiyMcOuDU_nNE_SUzJkcg"}"#

    static let small =
        #"{"kty":"RSA","n":"yVd3GwskQwgetAw6q6PnMumwVVAiGr8OoiG3xOg0PimUaFP65zdaq4xUy7DUtJ-S82ISF4xxUCAfD-TWHo"#
        + #"TNT2N0kQPJWpRSnl5I5htVEsI2Ays9z51e8q9J0SfYF-9BFizMOTS2-A3T-SCp0lwt7FHmFsKEmY3pLnhz8FF2b58","e":"AQAB"#
        + #""}"#

    static let hs256 =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9"
        + "leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

    static let rs256 =
        "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19"
        + "yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt"
        + "_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb"
        + "1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI"
        + "8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"

    static let es256 =
        "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19"
        + "yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU"
        + "1Q"

    static let es384 =
        "eyJhbGciOiJFUzM4NCJ9.RXhhbXBsZSBvZiBFUzM4NA.PGb088wK5_z6brntmgQokiTH5yetbCR0b2cA6paXLy0frd5SUb1ds6Az"
        + "05ubLDO7o_6hrrp_tV7Y_QMg7-57lyH-APqV0vm396IW72eST_AY5vo21VVmH78y5FkIK4B8"

    static let tokens: [(algorithm: IETF.RFC.`7518`.Algorithm, text: String)] = [
        (
            .rs384,
            "eyJhbGciOiJSUzM4NCJ9.cnVsZS5jb2Rlcw.AQS7wQiZYQAHYLqZ30MEwqcOSE54WgbEBVRCZuoffxt8hU4RlNrtY8Kmyjtc2fvE"
                + "nJ8x_0FawggByjTUcK_zAJM4uIxHt2RLy9BriYzS_IbTV6jcMT0oaKtHr4ZZPD9x5AI_5k3lSkuUo5PNs3JeDc45iseDdOHUBZ6W"
                + "4mff9cGCZ2-7ipLsq3mMMb4UVS4nMQN7oO2ssT1XK99Dkha3MhwLQL-dpb5CYnAo2QxAlv1d0uJ6qZPKyaXiMonPgNjtIHrqUnvh"
                + "cYhMtAYIGg6GJ9jyRkpr7ZfHSqZXt6k-CFoAwkSS4ik5O6VNSNo1VtiwCb03IaI3tsWpQC_393kPTg"
        ),
        (
            .rs512,
            "eyJhbGciOiJSUzUxMiJ9.cnVsZS5jb2Rlcw.TwmmjV_jrqtLgEDxc2xl1VHBgQ6iXfOQC6B0Z7GiulDoyBaa57-9NFnUuF3Llk_v"
                + "pDbFOLmO9Xktbzl1KujusM2s-8n06mkOttQN--a2VZHjuGHrxh5s8PzSzUSgKCJ2ULHCgQDAlZAoNaAMeb6eczM0r00GrWNWc5XS"
                + "hd8G6vArytEhsULkAqjSfr4mTVcfPP1_nAC1OFF-km2CmMz62c5Q-Cs3hvcOtRDC33rG9vOSMHtRZVc7hVVSw33ljWPTIJhtcUoC"
                + "YjoPU157QG5Qzl59bETUBWqEdOIIuvlR8MGk2ARnG3BBYGoa0zGXE3eAWJALQxcO_74WDa5-kZA4yg"
        ),
        (
            .ps256,
            "eyJhbGciOiJQUzI1NiJ9.cnVsZS5jb2Rlcw.bYWPGqn6M-0UxAAXe9qoweKAHavmWgwjKekLauPIXbDDoOdhX1PCw03KzPKqOs8P"
                + "wuvjDfJwgxECvlwSJyCrmvEXEonvSeU6lZnlqYnNfDlEBfIDKRHQd_g-DNksnFisQ5ksVAGYEGVnAsHMfGxQ29wTgEP5-Po7r1zu"
                + "8urZ78vA5NKzIrmzGtsuNIgzwPGYlqNnwl4uzr-3S_7ZJ851ElSwjhzdmCRYIBM2Qv0FviJLhpHEhJmlb0IHawGXnKNNccsFhqk9"
                + "C1q0Bgq1kgO3qvR62ysMvYsuxSt508BtmZsxxNGVAINFvmUfKzC_GuVLnU-gKmZwK3ul9mtH1lKHNw"
        ),
        (
            .ps384,
            "eyJhbGciOiJQUzM4NCJ9.cnVsZS5jb2Rlcw.a3MU21Iwrq3dN15axFf0lBNaKECS9W-RjD8RbqBQ8o_1LVHZETl24mZRRof-nsDn"
                + "GGt_DoLSB6RwDHQYpKn6yPg4chF6ACcPK-Bp8JogIXwmIdUMW4LFnwj4YpXlmH-svERUFQZS-l0WnwgPdJu1t55_ZRzKxXX8KH-i"
                + "4QRC9TLmoVqfx7BEsM0Jou2y_hEu8SFJwZlF7dryG6sOZICQPj0iqTIZOzka7KB-qq1BP4Jq0Qn-Yh0d9Rjpx2rydlTHLamHyEbP"
                + "4ljy-jzxtA3rLWUvMt9ennkfuvnkCDJJ-Z4KYOQEopqR_UEef6LyCDUs35Rx2Sj9TMhjR2zoXKr9rQ"
        ),
        (
            .ps512,
            "eyJhbGciOiJQUzUxMiJ9.cnVsZS5jb2Rlcw.LcglfB4KxBOnDXXW5n4fpogu4mpGf20EKeqSGOThcYX5tkit90PRzHp0bYxu0Pqr"
                + "TduYxf7Kx68PsVh4ynOB9MmxUTivLKKcylr9Tpl8Y73pZcO-f538Zo-8FB1jdcLT7XhBun6kEAc01Co3lTYxLeLkgRv46c4DTP7j"
                + "cc7yog_riG9J6DtQ3zfdXSUMHHdargiYDY3P2ZZqeOErAPHua2DkzgWGpyvsW5-o6pX1R2HDDFHCsX8Lw4NubclS-oI8t79416j-"
                + "s_dPltSL4aRxO2YIC7TJGNeF4CUpiyhAk8Y36BArwruP5SSImWS2AR24jdnoB_DQ1fDIPVspabiSgg"
        ),
        (
            .hs256,
            "eyJhbGciOiJIUzI1NiJ9.cnVsZS5jb2Rlcw.9Ls0QWd0Y8WcOIP0tVdND-uL5fD7qD3sAO57F0nWbnk"
        ),
        (
            .hs384,
            "eyJhbGciOiJIUzM4NCJ9.cnVsZS5jb2Rlcw.o_1B3_M-kl6oQRnZMSEadwk46nzUjEQaxVHFn3Pu5Kp8Jp5eFc-4t7EsY8410ahw"
        ),
        (
            .hs512,
            "eyJhbGciOiJIUzUxMiJ9.cnVsZS5jb2Rlcw.FEWwAc_GBzLg-lBlRKj5yqWR-iq32WwW9CDQfuIvgTp8qrhhl3eHlWluj_vshapo"
                + "aRGlFMBlhalmHYglxf9tCA"
        ),
    ]

    static func key(_ text: String) throws -> IETF.RFC.`7517`.Key {
        try IETF.RFC.`7517`.Key(text.utf8.map(Byte.init(bitPattern:)))
    }

    static func key(for algorithm: IETF.RFC.`7518`.Algorithm) throws -> IETF.RFC.`7517`.Key {
        try key(algorithm.description.hasPrefix("HS") ? secret : rsa)
    }

    static func changed(_ jws: IETF.RFC.`7515`.JWS, to algorithm: String) throws -> IETF.RFC.`7515`.JWS {
        IETF.RFC.`7515`.JWS(
            header: try IETF.RFC.`7515`.Header(algorithm: algorithm),
            payload: jws.payload,
            signature: jws.signature
        )
    }
}
