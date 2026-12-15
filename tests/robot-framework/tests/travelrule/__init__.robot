*** Settings ***
Documentation     H8 Travel Rule Policy Engine: HTTP acceptance tests.
...               One service instance is shared by the suites in this directory.
...               Suites that need their own instance (e.g. audit tampering) start one on another port.
Resource          ../../resources/travelrule.resource
Suite Setup       Start Travel Rule Service
Suite Teardown    Terminate All Processes    kill=True
Test Tags         H8
