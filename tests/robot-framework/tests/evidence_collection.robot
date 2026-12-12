*** Settings ***
Documentation     Acceptance test: collect and verify an evidence bundle (N1).
Resource          ../resources/chain_evidence_keywords.resource
Tags              N1    evidence

*** Variables ***
${RPC}            http://127.0.0.1:8545
${TX}             0xDEADBEEF
${CASE_ID}        C1
${TITLE}          Demo evidence
${KEYFILE}        analyst.json
${OUTPUT}         bundle.json

*** Test Cases ***
Collect an evidence bundle
    ${resp}=    Collect Evidence    ${RPC}    ${TX}    ${CASE_ID}    ${TITLE}    ${KEYFILE}    ${OUTPUT}
    Should Be Equal As Integers    ${resp.status_code}    200
    File Should Exist    ${OUTPUT}

Verify the collected bundle
    ${resp}=    Verify Evidence Bundle    ${OUTPUT}    ${RPC}    analyst.pub.json
    Should Be Equal As Integers    ${resp.status_code}    200
