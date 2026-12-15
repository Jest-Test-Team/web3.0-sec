*** Settings ***
Documentation     Boundary-value analysis of the EUR 1,000 unhosted-wallet threshold
...               (EU TFR 2023/1113, Art. 14(5) / 16(2): ownership must be verified for
...               transfers *above* EUR 1,000). The baseline policy is illustrative.
...
...               Equivalence classes: [0, 1000] -> allow, (1000, ∞) -> hold.
...               Boundaries: 999.99 / 1000 / 1000.00 / 1000.01, plus extremes.
Resource          ../../resources/travelrule.resource
Test Tags         functional    boundary    unhosted
Test Template     Unhosted Transfer Of

*** Test Cases ***                       AMOUNT                                      EXPECTED    REASON
Zero                                     0                                           allow
Smallest Unit                            0.01                                        allow
Just Below Threshold                     999.99                                      allow
Exactly At Threshold                     1000                                        allow
At Threshold With Trailing Zeros         1000.00                                     allow
At Threshold With Many Trailing Zeros    1000.000000                                 allow
Just Above Threshold                     1000.01                                     hold        UNHOSTED_OWNERSHIP_UNVERIFIED
Smallest Step Above Threshold            1000.000001                                 hold        UNHOSTED_OWNERSHIP_UNVERIFIED
Typical Amount Above Threshold           2500                                        hold        UNHOSTED_OWNERSHIP_UNVERIFIED
Very Large Amount Is Exact Decimal       9999999999999999999999999999999999999999    hold        UNHOSTED_OWNERSHIP_UNVERIFIED

*** Test Cases ***
Threshold Applies After FX Conversion
    [Documentation]    USD 1,100 is above EUR 1,000 at the policy's static FX rate.
    [Template]    NONE
    ${t}=    Load Transfer    unhosted-unverified    value.amount=1100    value.currency=USD
    Decision Should Be    ${t}    hold    UNHOSTED_OWNERSHIP_UNVERIFIED

Currency Without FX Rate Fails Closed
    [Documentation]    An unknown currency must be an error, never a silent allow.
    [Template]    NONE
    [Tags]    fail-closed
    ${t}=    Load Transfer    unhosted-unverified    value.currency=XYZ
    ${resp}=    Decide    ${t}    expected_status=422
    Error Code Should Be    ${resp}    decision_failed
