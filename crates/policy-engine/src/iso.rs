//! ISO 3166-1 alpha-2 country codes and ISO 17442 LEI checksums.

/// All officially assigned ISO 3166-1 alpha-2 codes.
pub const COUNTRIES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";

pub fn is_country(c: &str) -> bool {
    c.len() == 2 && COUNTRIES.split(' ').any(|x| x == c)
}

/// ISO 17442: 20 alphanumerics, last two digits are an ISO 7064 MOD 97-10 check.
pub fn is_lei(s: &str) -> bool {
    if s.len() != 20
        || !s.chars().all(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
        || !s[18..].chars().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    let mut rem: u32 = 0;
    for c in s.chars() {
        let v = c.to_digit(36).unwrap_or(0);
        for d in if v >= 10 { vec![v / 10, v % 10] } else { vec![v] } {
            rem = (rem * 10 + d) % 97;
        }
    }
    rem == 1
}

#[cfg(test)]
mod tests {
    #[test]
    fn countries_and_leis() {
        assert_eq!(super::COUNTRIES.split(' ').count(), 249);
        assert!(
            super::is_country("DE") && super::is_country("TW") && !super::is_country("XX") && !super::is_country("de")
        );
        assert!(super::is_lei("5493001KJTIIGC8Y1R12")); // Bloomberg Finance L.P.
        assert!(super::is_lei("529900T8BM49AURSDO55"));
        assert!(!super::is_lei("5493001KJTIIGC8Y1R13"));
        assert!(!super::is_lei("5493001KJTIIGC8Y1R1"));
    }
}
