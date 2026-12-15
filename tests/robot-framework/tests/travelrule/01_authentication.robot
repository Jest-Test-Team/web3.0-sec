*** Settings ***
Documentation     Every endpoint except /healthz requires a valid bearer token.
...               Risk: an unauthenticated caller could read policies, the audit trail
...               (transfer IDs, decisions) or trigger a policy reload.
Resource          ../../resources/travelrule.resource
Test Tags         security    auth

*** Variables ***
${BASE}           http://127.0.0.1:${TR_PORT}

*** Test Cases ***
Health Check Does Not Require Authentication
    ${resp}=    GET    ${BASE}/healthz    expected_status=200
    Should Be True    ${resp.json()}[ok]
    Should Be True    ${resp.json()}[policies] >= 1

Protected Endpoint Rejects Missing Token
    [Template]    Request Without Token Should Be Rejected
    GET     /v1/policies
    GET     /v1/policy
    GET     /v1/audit
    GET     /v1/audit/verify
    POST    /v1/decide
    POST    /v1/ivms101/validate
    POST    /v1/ivms101/redact
    POST    /v1/policies/reload

Protected Endpoint Rejects Invalid Token
    [Template]    Request With Authorization Header Should Be Rejected
    Bearer wrong-token
    Bearer ${TR_TOKEN}x
    Bearer ${EMPTY}
    bearer ${TR_TOKEN}
    Basic ${TR_TOKEN}
    ${TR_TOKEN}

Valid Token Is Accepted
    ${resp}=    GET On Session    ${TR_SESSION}    /v1/policies    expected_status=200
    Should Not Be Empty    ${resp.json()}[policies]

Unauthorized Response Does Not Leak Details
    ${resp}=    GET    ${BASE}/v1/audit    expected_status=401
    Error Code Should Be    ${resp}    unauthorized
    Should Not Contain    ${resp.text}    records
    Should Not Contain    ${resp.text}    ${TR_TOKEN}

*** Keywords ***
Request Without Token Should Be Rejected
    [Arguments]    ${method}    ${path}
    ${resp}=    Run Keyword    ${method}    ${BASE}${path}    expected_status=401
    Error Code Should Be    ${resp}    unauthorized

Request With Authorization Header Should Be Rejected
    [Arguments]    ${header}
    ${headers}=    Create Dictionary    Authorization=${header}
    ${resp}=    GET    ${BASE}/v1/policies    headers=${headers}    expected_status=401
    Error Code Should Be    ${resp}    unauthorized
