package collector

import (
	"encoding/hex"

	"golang.org/x/crypto/sha3"
)

// Topic returns keccak256(signature) as a 0x-prefixed log topic.
func Topic(signature string) string {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(signature))
	return "0x" + hex.EncodeToString(h.Sum(nil))
}

// Event signatures the EVM source decodes.
var (
	TopicTransfer       = Topic("Transfer(address,address,uint256)")
	TopicApproval       = Topic("Approval(address,address,uint256)")
	TopicApprovalForAll = Topic("ApprovalForAll(address,address,bool)")

	// EIP-1967 proxies.
	TopicUpgraded       = Topic("Upgraded(address)")
	TopicAdminChanged   = Topic("AdminChanged(address,address)")
	TopicBeaconUpgraded = Topic("BeaconUpgraded(address)")

	// Safe (Gnosis Safe) owner, threshold, module and guard changes.
	TopicAddedOwner       = Topic("AddedOwner(address)")
	TopicRemovedOwner     = Topic("RemovedOwner(address)")
	TopicChangedThreshold = Topic("ChangedThreshold(uint256)")
	TopicEnabledModule    = Topic("EnabledModule(address)")
	TopicDisabledModule   = Topic("DisabledModule(address)")
	TopicChangedGuard     = Topic("ChangedGuard(address)")

	// Tether (USDT) issuer controls.
	TopicAddedBlackList      = Topic("AddedBlackList(address)")
	TopicRemovedBlackList    = Topic("RemovedBlackList(address)")
	TopicDestroyedBlackFunds = Topic("DestroyedBlackFunds(address,uint256)")
	TopicIssue               = Topic("Issue(uint256)")
	TopicRedeem              = Topic("Redeem(uint256)")

	// Circle FiatToken (USDC) issuer controls.
	TopicBlacklisted   = Topic("Blacklisted(address)")
	TopicUnBlacklisted = Topic("UnBlacklisted(address)")
	TopicMint          = Topic("Mint(address,address,uint256)")
	TopicBurn          = Topic("Burn(address,uint256)")

	// Pausable (both).
	TopicPause   = Topic("Pause()")
	TopicUnpause = Topic("Unpause()")
)

// adminTopics are decoded from watched contracts and stablecoins.
func adminTopics() []string {
	return []string{TopicUpgraded, TopicAdminChanged, TopicBeaconUpgraded,
		TopicAddedOwner, TopicRemovedOwner, TopicChangedThreshold, TopicEnabledModule, TopicDisabledModule, TopicChangedGuard,
		TopicAddedBlackList, TopicRemovedBlackList, TopicDestroyedBlackFunds, TopicIssue, TopicRedeem,
		TopicBlacklisted, TopicUnBlacklisted, TopicMint, TopicBurn, TopicPause, TopicUnpause}
}
