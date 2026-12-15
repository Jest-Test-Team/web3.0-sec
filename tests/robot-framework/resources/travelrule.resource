*** Settings ***
Documentation     Keywords for the H8 Travel Rule decision service (go/travelrule).
...               The suite builds the real service binary, starts it on a loopback
...               port with a throwaway bearer token, and talks to it over HTTP.
Library           Collections
Library           OperatingSystem
Library           Process
Library           RequestsLibrary
Library           ../libraries/TravelRuleData.py

*** Variables ***
${TR_PORT}        18188
${TR_TOKEN}       robot-acceptance-token
${TR_BIN}         ${EMPTY}
${TR_SESSION}     tr
${REPO_ROOT}      ${CURDIR}/../../..

*** Keywords ***
Build Travel Rule Binary
    [Documentation]    Builds the service unless ${TR_BIN} already points at a binary.
    IF    $TR_BIN
        File Should Exist    ${TR_BIN}
        RETURN    ${TR_BIN}
    END
    ${bin}=    Set Variable    ${OUTPUT DIR}/bin/travelrule
    ${r}=    Run Process    go    build    -o    ${bin}    ./cmd/travelrule
    ...    cwd=${REPO_ROOT}/go/travelrule    stderr=STDOUT
    Should Be Equal As Integers    ${r.rc}    0    go build failed:\n${r.stdout}
    Set Global Variable    ${TR_BIN}    ${bin}
    RETURN    ${bin}

Start Travel Rule Service
    [Documentation]    Starts a service with its own work dir and audit log.
    [Arguments]    ${port}=${TR_PORT}    ${alias}=travelrule    ${workdir}=${OUTPUT DIR}/run-${alias}
    ${bin}=    Build Travel Rule Binary
    Remove Directory    ${workdir}    recursive=True
    Create Directory    ${workdir}
    Write Service Config    ${workdir}/service.json    ${port}    ${workdir}/audit.jsonl
    Start Process    ${bin}    serve    -config    ${workdir}/service.json
    ...    alias=${alias}    cwd=${workdir}    stdout=${workdir}/service.log    stderr=STDOUT
    ...    env:CEG_TRAVELRULE_TOKENS=${TR_TOKEN}
    Wait Until Keyword Succeeds    40x    250ms    Service Should Be Healthy    ${port}    ${alias}
    ${headers}=    Create Dictionary    Authorization=Bearer ${TR_TOKEN}
    Create Session    ${TR_SESSION}    http://127.0.0.1:${port}    headers=${headers}
    RETURN    ${workdir}

Restart Travel Rule Service On Existing Work Dir
    [Documentation]    Starts the service again on a work dir that already has an audit log.
    ...    Returns the process result if the service exits on its own within ${timeout}.
    [Arguments]    ${workdir}    ${alias}=travelrule-restart    ${timeout}=5s
    Start Process    ${TR_BIN}    serve    -config    ${workdir}/service.json
    ...    alias=${alias}    cwd=${workdir}    stdout=${workdir}/restart.log    stderr=STDOUT
    ...    env:CEG_TRAVELRULE_TOKENS=${TR_TOKEN}
    ${r}=    Wait For Process    ${alias}    timeout=${timeout}    on_timeout=kill
    RETURN    ${r}

Service Should Be Healthy
    [Arguments]    ${port}=${TR_PORT}    ${alias}=travelrule
    ${running}=    Is Process Running    ${alias}
    IF    not ${running}
        ${r}=    Wait For Process    ${alias}    timeout=1s
        Fail    Service exited with rc=${r.rc}:\n${r.stdout}
    END
    ${resp}=    GET    http://127.0.0.1:${port}/healthz    expected_status=200
    Should Be True    ${resp.json()}[ok]

Stop Travel Rule Service
    [Arguments]    ${alias}=travelrule
    Delete All Sessions
    Terminate Process    ${alias}

Decide
    [Documentation]    POSTs a transfer to /v1/decide and returns the response.
    [Arguments]    ${transfer}    ${expected_status}=200
    ${resp}=    POST On Session    ${TR_SESSION}    /v1/decide    json=${transfer}
    ...    expected_status=${expected_status}
    RETURN    ${resp}

Decision Should Be
    [Documentation]    Decides ${transfer} and checks the decision and, optionally, a reason code.
    [Arguments]    ${transfer}    ${expected}    ${reason}=${EMPTY}
    ${resp}=    Decide    ${transfer}
    ${decision}=    Set Variable    ${resp.json()}[decision]
    Should Be Equal    ${decision}[decision]    ${expected}
    ...    msg=Expected ${expected} but got ${decision}[decision] (reasons: ${decision}[reasons])
    IF    $reason
        ${codes}=    Reason Codes    ${decision}
        List Should Contain Value    ${codes}    ${reason}
    END
    RETURN    ${decision}

Unhosted Transfer Of
    [Documentation]    Decision for an unhosted-wallet transfer of the given EUR value.
    [Arguments]    ${amount}    ${expected}    ${reason}=${EMPTY}
    ${t}=    Load Transfer    unhosted-unverified    value.amount=${amount}
    Decision Should Be    ${t}    ${expected}    ${reason}

Error Code Should Be
    [Arguments]    ${resp}    ${code}
    Should Be Equal    ${resp.json()}[error][code]    ${code}

Audit Chain Should Be Intact
    ${resp}=    GET On Session    ${TR_SESSION}    /v1/audit/verify    expected_status=200
    Should Be True    ${resp.json()}[ok]    msg=Audit chain problems: ${resp.json()}[problems]
    Should Be Empty    ${resp.json()}[problems]
    RETURN    ${resp.json()}
