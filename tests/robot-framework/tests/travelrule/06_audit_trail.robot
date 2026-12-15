*** Settings ***
Documentation     The audit trail is a hash chain: each record links to the previous one.
...               Regulators rely on it, so it must be complete, PII-free and tamper-evident.
...               This suite runs its own service instance so the record count is known.
Resource          ../../resources/travelrule.resource
Suite Setup       Start Audit Service
Suite Teardown    Run Keywords    Stop Travel Rule Service    audit
...               AND    Start Shared Session Again
Test Tags         audit    security

*** Variables ***
${AUDIT_PORT}     18189
${AUDIT_DIR}      ${EMPTY}

*** Test Cases ***
Every Decision Is Appended To The Audit Log
    FOR    ${name}    IN    eu-hosted    sanctioned    unhosted-unverified
        ${t}=    Load Transfer    ${name}
        Decide    ${t}
    END
    ${resp}=    GET On Session    ${TR_SESSION}    /v1/audit    expected_status=200
    ${records}=    Set Variable    ${resp.json()}[records]
    Length Should Be    ${records}    3
    Should Be Equal    ${records}[0][decision]    allow
    Should Be Equal    ${records}[1][decision]    reject
    Should Be Equal    ${records}[2][decision]    hold

Records Form A Hash Chain
    ${resp}=    GET On Session    ${TR_SESSION}    /v1/audit
    ${records}=    Set Variable    ${resp.json()}[records]
    Should Match Regexp    ${records}[0][prev]    ^sha256:0{64}$
    FOR    ${i}    IN RANGE    1    ${{len($records)}}
        Should Be Equal As Integers    ${records}[${i}][seq]    ${i}
        Should Be Equal    ${records}[${i}][prev]    ${records}[${i - 1}][hash]
    END

Audit Records Contain No Personal Data
    [Tags]    privacy
    ${resp}=    GET On Session    ${TR_SESSION}    /v1/audit
    FOR    ${pii}    IN    Müller    Dubois    Hauptstraße    0x00000000000000000000000000000000000a11ce
        Should Not Contain    ${resp.text}    ${pii}
    END

Audit Read Can Start From An Offset
    ${resp}=    GET On Session    ${TR_SESSION}    /v1/audit    params=from=2
    Length Should Be    ${resp.json()}[records]    1
    Should Be Equal As Integers    ${resp.json()}[records][0][seq]    2

Intact Chain Verifies
    ${rep}=    Audit Chain Should Be Intact
    Should Be Equal As Integers    ${rep}[records]    3

Service Refuses To Start On A Tampered Audit Log
    [Documentation]    Someone edits a past decision from "reject" to "allow" on disk.
    ...    On restart the service must detect the broken chain and refuse to run,
    ...    instead of appending new records to a forged history.
    [Tags]    tamper
    Stop Travel Rule Service    audit
    Tamper Audit Record    ${AUDIT_DIR}/audit.jsonl    1    decision    allow
    ${r}=    Restart Travel Rule Service On Existing Work Dir    ${AUDIT_DIR}
    Should Not Be Equal As Integers    ${r.rc}    0    msg=Service started on a tampered audit log
    ${log}=    Get File    ${AUDIT_DIR}/restart.log
    Should Contain    ${log}    is broken: record 1: content does not match its hash

*** Keywords ***
Start Audit Service
    ${dir}=    Start Travel Rule Service    port=${AUDIT_PORT}    alias=audit
    Set Suite Variable    ${AUDIT_DIR}    ${dir}

Start Shared Session Again
    [Documentation]    Re-creates the session for the shared service started in __init__.robot.
    ${headers}=    Create Dictionary    Authorization=Bearer ${TR_TOKEN}
    Create Session    ${TR_SESSION}    http://127.0.0.1:${TR_PORT}    headers=${headers}
