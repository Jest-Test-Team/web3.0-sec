*** Settings ***
Documentation     Pre-transaction decisions: allow / hold / reject, and policy selection by date.
Resource          ../../resources/travelrule.resource
Test Tags         functional    decision

*** Test Cases ***
Hosted EU Transfer With Complete Data Is Allowed
    [Tags]    smoke
    ${t}=    Load Transfer    eu-hosted
    ${d}=    Decision Should Be    ${t}    allow
    Should Be Empty    ${d}[reasons]
    List Should Contain Value    ${d}[obligations]    transmit_travel_rule_data
    List Should Contain Value    ${d}[obligations]    record_keeping

Transfer To Sanctioned Counterparty Is Rejected
    [Tags]    smoke    sanctions
    ${t}=    Load Transfer    sanctioned
    ${d}=    Decision Should Be    ${t}    reject    RULE:sanctioned-counterparty
    List Should Contain Value    ${d}[obligations]    escalate_to_compliance

Reject Wins Over Review When Several Rules Match
    [Documentation]    The sanctioned example also triggers the high-risk (review) rule.
    ...    The most severe action must decide the outcome.
    [Tags]    sanctions
    ${t}=    Load Transfer    sanctioned
    ${d}=    Decision Should Be    ${t}    reject
    ${codes}=    Reason Codes    ${d}
    List Should Contain Value    ${codes}    RULE:sanctioned-counterparty
    List Should Contain Value    ${codes}    RULE:high-risk-counterparty

Sanctioned Flag Alone Is Enough To Reject
    [Documentation]    A low risk score must not soften a sanctions hit.
    [Tags]    sanctions
    ${t}=    Load Transfer    sanctioned    risk.score=${0}    risk.level=low
    Decision Should Be    ${t}    reject    RULE:sanctioned-counterparty

Unverified Unhosted Wallet Above Threshold Is Held
    [Tags]    smoke    unhosted
    ${t}=    Load Transfer    unhosted-unverified
    ${d}=    Decision Should Be    ${t}    hold    UNHOSTED_OWNERSHIP_UNVERIFIED
    List Should Contain Value    ${d}[obligations]    verify_wallet_ownership

Decision Is Deterministic For The Same Input
    [Documentation]    Same transfer, same policy: same decision ID and input hash.
    ...    Needed so that a decision can be reproduced later for auditors.
    [Tags]    reproducibility
    ${t}=    Load Transfer    eu-hosted
    ${a}=    Decide    ${t}
    ${b}=    Decide    ${t}
    Should Be Equal    ${a.json()}[decision][decision_id]    ${b.json()}[decision][decision_id]
    Should Be Equal    ${a.json()}[decision][input_hash]    ${b.json()}[decision][input_hash]

Decision Records The Policy That Was Applied
    ${t}=    Load Transfer    eu-hosted
    ${resp}=    Decide    ${t}
    ${applied}=    Set Variable    ${resp.json()}[decision][applied]
    ${policy}=    GET On Session    ${TR_SESSION}    /v1/policies
    ${p}=    Set Variable    ${policy.json()}[policies][0]
    Should Be Equal    ${resp.json()}[audit][policy_id]    ${p}[id]
    Should Be Equal    ${resp.json()}[audit][policy_version]    ${p}[version]
    Should Be Equal    ${resp.json()}[audit][policy_hash]    ${p}[hash]
    Should Not Be Empty    ${applied}

Transfer Before Any Policy Takes Effect Is Refused
    [Documentation]    No policy is in effect before 2026-01-01; the service must not
    ...    fall back to a later policy (look-ahead).
    [Tags]    policy-selection
    ${t}=    Load Transfer    eu-hosted    at=2025-06-01T00:00:00Z
    ${resp}=    Decide    ${t}    expected_status=409
    Error Code Should Be    ${resp}    no_policy

Policy Lookup By Date
    [Tags]    policy-selection
    ${resp}=    GET On Session    ${TR_SESSION}    /v1/policy    params=at=2026-12-10T00:00:00Z
    ...    expected_status=200
    Should Be Equal    ${resp.json()}[id]    ceg-baseline
    ${resp}=    GET On Session    ${TR_SESSION}    /v1/policy    params=at=2025-01-01T00:00:00Z
    ...    expected_status=404
    Error Code Should Be    ${resp}    no_policy
