*** Settings ***
Documentation     Negative tests: malformed or unexpected input must be refused with a
...               clear error, never decided on.
Resource          ../../resources/travelrule.resource
Test Tags         negative    input-validation

*** Test Cases ***
Malformed JSON Is Rejected
    ${resp}=    POST On Session    ${TR_SESSION}    /v1/decide    data={not json
    ...    expected_status=400
    Error Code Should Be    ${resp}    bad_request

Empty Body Is Rejected
    ${resp}=    POST On Session    ${TR_SESSION}    /v1/decide    data=${EMPTY}
    ...    expected_status=400
    Error Code Should Be    ${resp}    bad_request

Unknown Top-Level Field Is Rejected
    [Documentation]    Strict decoding prevents a typo (e.g. "walet") from being silently ignored.
    ${t}=    Load Transfer    eu-hosted    unexpected=1
    ${resp}=    Decide    ${t}    expected_status=400
    Error Code Should Be    ${resp}    bad_request
    Should Contain    ${resp.json()}[error][message]    unexpected

Invalid Decimal Amount Is Rejected
    [Template]    Value Amount Should Be Rejected
    abc
    ${EMPTY}
    1e3
    1,000
    1.2.3
    0x10
    --5
    NaN
    Infinity

Invalid Enum Value Is Rejected
    [Template]    Field Should Be Rejected
    wallet       custodial
    wallet       HOSTED
    direction    sideways

Oversized Body Is Rejected
    [Documentation]    The default body limit is 1 MiB.
    ...    Observation: the service answers 400, not 413 Payload Too Large.
    ${big}=    Evaluate    '{"id":"' + 'a' * (2 * 1024 * 1024) + '"}'
    ${resp}=    POST On Session    ${TR_SESSION}    /v1/decide    data=${big}
    ...    expected_status=400
    Should Contain    ${resp.json()}[error][message]    too large

Error Message Does Not Echo The Request Body
    [Documentation]    Request bodies carry PII (IVMS101); errors must not reflect it back.
    [Tags]    security    privacy
    ${t}=    Load Transfer    eu-hosted    value.amount=not-a-number
    ${resp}=    Decide    ${t}    expected_status=422
    Should Not Contain    ${resp.text}    Müller
    Should Not Contain    ${resp.text}    Hauptstraße

*** Keywords ***
Value Amount Should Be Rejected
    [Arguments]    ${amount}
    ${t}=    Load Transfer    unhosted-unverified    value.amount=${amount}
    ${resp}=    Decide    ${t}    expected_status=422
    Error Code Should Be    ${resp}    invalid_input

Field Should Be Rejected
    [Arguments]    ${field}    ${value}
    ${t}=    Load Transfer    eu-hosted
    Set Field    ${t}    ${field}    ${value}
    ${resp}=    Decide    ${t}    expected_status=422
    Error Code Should Be    ${resp}    invalid_input
