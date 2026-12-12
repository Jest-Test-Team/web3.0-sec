# Squish sample test case for ChainEvidence Guard (Python).
# Adapt object names to the real application once the GUI exists.

from squish import *

def main():
    startApplication("ChainEvidenceGuard")  # <-- replace with the real AUT name
    # Example: open the evidence collection dialog and verify it appears.
    waitForObject(":Collect Evidence_button")
    activateItem(waitForObject(":Collect Evidence_button"))
    test.verify(waitForObject(":Evidence Collection_dialog").visible)
