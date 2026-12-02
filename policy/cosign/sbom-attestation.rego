# Policy evaluated by `cosign verify-attestation --type cyclonedx --policy ...`
# at promotion time. Input is the verified in-toto statement.
# Cosign requires `package signature` and a boolean `allow`.
package signature

import rego.v1

default allow := false

allow if {
	input.predicateType == "https://cyclonedx.org/bom"
	input.predicate.bomFormat == "CycloneDX"
	count(input.predicate.components) > 0
}
