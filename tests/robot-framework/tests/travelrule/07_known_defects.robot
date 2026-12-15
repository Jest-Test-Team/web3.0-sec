*** Settings ***
Documentation     Tests for defects found during exploratory testing, written to the
...               *expected* behaviour. They fail until the defect is fixed.
...               Run with ``--skiponfailure known-defect`` so CI stays green while the
...               report still lists them; remove the tag once a fix lands.
...               Details: tests/robot-framework/docs/defects.md
Resource          ../../resources/travelrule.resource
Test Tags         known-defect

*** Test Cases ***
DEF-001 Negative Fiat Value Must Be Rejected
    [Documentation]    A negative ``value.amount`` on an unhosted-wallet transfer is decided
    ...    as ``allow``, so the unhosted-wallet ownership check is skipped. Any value that
    ...    is negative must be refused as invalid input.
    [Tags]    negative    fail-open    severity-high
    ${t}=    Load Transfer    unhosted-unverified    value.amount=-100000
    ${resp}=    Decide    ${t}    expected_status=422
    Error Code Should Be    ${resp}    invalid_input

DEF-002 Negative Asset Amount Must Be Rejected
    [Tags]    negative    severity-medium
    ${t}=    Load Transfer    eu-hosted    amount=-500
    ${resp}=    Decide    ${t}    expected_status=422
    Error Code Should Be    ${resp}    invalid_input

DEF-003 Missing Risk Assessment Must Not Be Allowed
    [Documentation]    With no ``risk`` object, a transfer that would be rejected as
    ...    sanctioned is allowed. Missing screening data should fail closed
    ...    (``review``, ``hold`` or an error), not allow. Needs a product decision.
    [Tags]    fail-open    severity-high    needs-clarification
    ${t}=    Load Transfer    sanctioned
    Remove Field    ${t}    risk
    ${resp}=    Decide    ${t}    expected_status=any
    IF    ${resp.status_code} == 200
        Should Not Be Equal    ${resp.json()}[decision][decision]    allow
        ...    msg=Transfer with no risk assessment was allowed
    END
