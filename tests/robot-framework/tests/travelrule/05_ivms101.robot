*** Settings ***
Documentation     IVMS101 (interVASP Messaging Standard) validation and PII redaction.
Resource          ../../resources/travelrule.resource
Test Tags         functional    ivms101

*** Test Cases ***
Complete Payload Passes Strict Validation
    [Tags]    smoke
    ${payload}=    Load IVMS101    complete
    ${rep}=    Validate IVMS101    ${payload}    require_originator=${True}
    ...    require_beneficiary=${True}    require_vasps=${True}
    Should Be True    ${rep}[valid]
    Should Be Equal As Integers    ${rep}[errors]    0

Broken Payload Reports Every Problem With A JSON Pointer
    ${payload}=    Load IVMS101    broken
    ${rep}=    Validate IVMS101    ${payload}
    Should Not Be True    ${rep}[valid]
    Should Be True    ${rep}[errors] > 0
    ${codes}=    Evaluate    [i['code'] for i in $rep['issues']]
    List Should Contain Value    ${codes}    INVALID_LEI
    List Should Contain Value    ${codes}    LEGAL_NAME_REQUIRED
    FOR    ${issue}    IN    @{rep}[issues]
        Should Start With    ${issue}[pointer]    /
    END

LEI Check Digits Are Verified
    [Documentation]    ISO 17442 LEI uses ISO 7064 mod 97-10; changing one digit must be caught.
    ${payload}=    Load IVMS101    complete
    Set Field    ${payload}    originatingVASP.originatingVASP.legalPerson.nationalIdentification.nationalIdentifier
    ...    5493001KJTIIGC8Y1R13
    ${rep}=    Validate IVMS101    ${payload}
    ${codes}=    Evaluate    [i['code'] for i in $rep['issues']]
    List Should Contain Value    ${codes}    INVALID_LEI

Unknown Validation Option Is Rejected
    ${payload}=    Load IVMS101    complete
    ${opts}=    Create Dictionary    complete=${True}
    ${body}=    Create Dictionary    payload=${payload}    options=${opts}
    ${resp}=    POST On Session    ${TR_SESSION}    /v1/ivms101/validate    json=${body}
    ...    expected_status=400
    Error Code Should Be    ${resp}    bad_request

Redaction Removes All Personal Data
    [Tags]    privacy    security
    ${payload}=    Load IVMS101    complete
    ${resp}=    POST On Session    ${TR_SESSION}    /v1/ivms101/redact    json=${payload}
    ...    expected_status=200
    FOR    ${pii}    IN    Müller    Anna    Hauptstraße    Berlin    1988-04-02
        Should Not Contain    ${resp.text}    ${pii}
    END
    Should Contain    ${resp.text}    sha256:

Redaction Is Deterministic
    [Documentation]    The same value must always hash the same, so redacted records can be correlated.
    [Tags]    privacy
    ${payload}=    Load IVMS101    complete
    ${a}=    POST On Session    ${TR_SESSION}    /v1/ivms101/redact    json=${payload}
    ${b}=    POST On Session    ${TR_SESSION}    /v1/ivms101/redact    json=${payload}
    Should Be Equal    ${a.text}    ${b.text}

*** Keywords ***
Validate IVMS101
    [Arguments]    ${payload}    &{options}
    Set To Dictionary    ${options}    today=2026-12-10
    ${body}=    Create Dictionary    payload=${payload}    options=${options}
    ${resp}=    POST On Session    ${TR_SESSION}    /v1/ivms101/validate    json=${body}
    ...    expected_status=200
    RETURN    ${resp.json()}
