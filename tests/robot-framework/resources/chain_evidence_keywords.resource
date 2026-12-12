*** Settings ***
Documentation     Reusable keywords for ChainEvidence Guard acceptance tests.
Library           RequestsLibrary
Library           OperatingSystem

*** Variables ***
${CEG_API_BASE}   http://127.0.0.1:8080
${CEG_KEY}        ${ENV_VAR_NOT_SET}

*** Keywords ***
Collect Evidence
    [Arguments]    ${rpc}=    ${tx}=    ${case_id}=    ${title}=    ${keyfile}=    ${output}=
    ${body}=    Create Dictionary    rpc=${rpc}    tx=${tx}    case_id=${case_id}    title=${title}
    ${headers}=    Create Dictionary    Authorization=Bearer ${CEG_KEY}
    ${resp}=    POST    ${CEG_API_BASE}/evidence/collect    json=${body}    headers=${headers}
    Create File    ${output}    ${resp.content}
    [Return]    ${resp}

Verify Evidence Bundle
    [Arguments]    ${bundle}=    ${anchor_rpc}=    ${trust_key}=
    ${body}=    Create Dictionary    bundle=${bundle}    anchor_rpc=${anchor_rpc}    trust_key=${trust_key}
    ${headers}=    Create Dictionary    Authorization=Bearer ${CEG_KEY}
    ${resp}=    POST    ${CEG_API_BASE}/evidence/verify    json=${body}    headers=${headers}
    [Return]    ${resp}
