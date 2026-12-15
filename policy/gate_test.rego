# Unit tests for the gate policy: `opa test policy/ -v`
# Every rule gets at least one positive and one negative case.
package devsecops.gate_test

import rego.v1

import data.devsecops.gate

clean := {
	"evaluated_at": "2026-12-01T00:00:00Z",
	"reports": {"sast": true, "iac": true, "secrets": true, "dependencies": true, "vulnerabilities": true, "inventory": true},
	"vulnerabilities": [],
	"sbom": {"formats": {"cyclonedx": true, "spdx": true}, "coverage": 1.0, "missing": [], "inventory_size": 900},
	"signing": {"signature_verified": true, "sbom_attestation_verified": true, "provenance_verified": true},
	"dependencies": {"untrusted_registry": [], "internal_scope_public": [], "missing_integrity": [], "typosquat_suspects": []},
	"sast": [],
	"iac": [],
	"secrets": [],
}

log4shell := {
	"id": "CVE-2021-44228", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1",
	"cvss": 10.0, "epss": 0.944, "fix_available": true, "fixed_version": "2.15.0",
}

# --- baseline -------------------------------------------------------------
test_clean_input_passes if {
	gate.decision == "pass" with input as clean
}

# --- S1: vulnerable library ---------------------------------------------
test_fixable_critical_fails if {
	gate.decision == "fail" with input as object.union(clean, {"vulnerabilities": [log4shell]})
}

test_waived_critical_passes if {
	w := [{"kind": "vuln", "id": "CVE-2021-44228", "scope": {"package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}, "owner": "secops", "reason": "test", "expires": "2027-01-01T00:00:00Z"}]
	gate.decision == "pass" with input as object.union(clean, {"vulnerabilities": [log4shell]})
		with data.waivers as w
}

test_waiver_for_other_version_does_not_apply if {
	w := [{"kind": "vuln", "id": "CVE-2021-44228", "scope": {"package": "org.apache.logging.log4j:log4j-core", "version": "2.15.0"}, "owner": "secops", "reason": "test", "expires": "2027-01-01T00:00:00Z"}]
	gate.decision == "fail" with input as object.union(clean, {"vulnerabilities": [log4shell]})
		with data.waivers as w
}

test_waiver_without_scope_does_not_apply if {
	w := [{"kind": "vuln", "id": "CVE-2021-44228", "owner": "secops", "reason": "test", "expires": "2027-01-01T00:00:00Z"}]
	inp := object.union(clean, {"vulnerabilities": [log4shell]})
	gate.decision == "fail" with input as inp with data.waivers as w
	count(gate.warn) == 2 with input as inp with data.waivers as w
}

test_sast_waiver_bound_to_file if {
	f := {"rule": "sequelize-injection", "severity": "ERROR", "location": "routes/search.ts:23"}
	g := {"rule": "sequelize-injection", "severity": "ERROR", "location": "routes/login.ts:34"}
	w := [{"kind": "sast", "id": "sequelize-injection", "scope": {"path": "routes/search.ts"}, "owner": "secops", "reason": "test", "expires": "2027-01-01T00:00:00Z"}]
	gate.decision == "pass" with input as object.union(clean, {"sast": [f]}) with data.waivers as w
	gate.decision == "quarantine" with input as object.union(clean, {"sast": [f, g]}) with data.waivers as w
}

test_epss_lookup_failure_quarantines if {
	gate.decision == "quarantine" with input as object.union(clean, {"epss_status": "failed"})
}

test_expired_waiver_fails_and_warns if {
	w := [{"kind": "vuln", "id": "CVE-2021-44228", "scope": {"package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}, "owner": "secops", "reason": "test", "expires": "2026-11-01T00:00:00Z"}]
	inp := object.union(clean, {"vulnerabilities": [log4shell]})
	gate.decision == "fail" with input as inp with data.waivers as w
	count(gate.warn) == 1 with input as inp with data.waivers as w
}

test_unfixable_high_quarantines if {
	v := object.union(log4shell, {"fix_available": false, "fixed_version": ""})
	gate.decision == "quarantine" with input as object.union(clean, {"vulnerabilities": [v]})
}

test_high_epss_low_cvss_fails if {
	v := object.union(log4shell, {"cvss": 5.3, "epss": 0.5})
	gate.decision == "fail" with input as object.union(clean, {"vulnerabilities": [v]})
}

test_cvss_below_threshold_passes if {
	v := object.union(log4shell, {"cvss": 6.9, "epss": 0.01})
	gate.decision == "pass" with input as object.union(clean, {"vulnerabilities": [v]})
}

test_cvss_at_threshold_fails if {
	v := object.union(log4shell, {"cvss": 7.0, "epss": 0.0})
	gate.decision == "fail" with input as object.union(clean, {"vulnerabilities": [v]})
}

test_medium_budget_quarantines if {
	vs := [object.union(log4shell, {"id": sprintf("CVE-2026-%d", [i]), "cvss": 5.0, "epss": 0.0}) | some i in numbers.range(1, 51)]
	gate.decision == "quarantine" with input as object.union(clean, {"vulnerabilities": vs})
}

# --- S2: missing / incomplete SBOM --------------------------------------
test_missing_sbom_fails if {
	s := {"formats": {"cyclonedx": false, "spdx": false}, "coverage": 0, "missing": [], "inventory_size": 900}
	gate.decision == "fail" with input as object.union(clean, {"sbom": s})
}

test_partial_sbom_coverage_fails if {
	s := {"formats": {"cyclonedx": true, "spdx": true}, "coverage": 0.98, "missing": ["a@1", "b@2"], "inventory_size": 100}
	gate.decision == "fail" with input as object.union(clean, {"sbom": s})
}

# --- S3: unsigned image / no provenance ---------------------------------
test_unsigned_image_fails if {
	s := {"signature_verified": false, "sbom_attestation_verified": false, "provenance_verified": false}
	r := gate.result with input as object.union(clean, {"signing": s})
	r.decision == "fail"
	count(r.deny) == 3
}

test_missing_provenance_only_fails if {
	s := {"signature_verified": true, "sbom_attestation_verified": true, "provenance_verified": false}
	gate.decision == "fail" with input as object.union(clean, {"signing": s})
}

# --- S4: dependency confusion -------------------------------------------
test_untrusted_registry_fails if {
	d := object.union(clean.dependencies, {"untrusted_registry": [{"name": "juice-internal-utils", "host": "evil.example.com"}]})
	gate.decision == "fail" with input as object.union(clean, {"dependencies": d})
}

test_internal_scope_from_public_fails if {
	d := object.union(clean.dependencies, {"internal_scope_public": [{"name": "@internal/auth", "host": "registry.npmjs.org"}]})
	gate.decision == "fail" with input as object.union(clean, {"dependencies": d})
}

test_missing_integrity_fails if {
	d := object.union(clean.dependencies, {"missing_integrity": [{"name": "left-pad", "version": "1.3.0"}]})
	gate.decision == "fail" with input as object.union(clean, {"dependencies": d})
}

# --- S5: typosquatting --------------------------------------------------
test_typosquat_quarantines if {
	d := object.union(clean.dependencies, {"typosquat_suspects": [{"name": "crossenv", "similar_to": "cross-env", "distance": 1}]})
	gate.decision == "quarantine" with input as object.union(clean, {"dependencies": d})
}

# --- SAST / IaC / secrets -----------------------------------------------
test_sast_error_quarantines if {
	f := [{"rule": "test.fake-sast-rule", "severity": "ERROR", "location": "routes/search.ts:23"}]
	gate.decision == "quarantine" with input as object.union(clean, {"sast": f})
}

test_sast_warning_passes if {
	f := [{"rule": "some.rule", "severity": "WARNING", "location": "a.ts:1"}]
	gate.decision == "pass" with input as object.union(clean, {"sast": f})
}

test_iac_high_fails if {
	m := [{"id": "TEST-IAC-001", "severity": "HIGH", "target": "Dockerfile", "title": "Image user should not be 'root'"}]
	gate.decision == "fail" with input as object.union(clean, {"iac": m})
}

test_secret_fails if {
	s := [{"id": "test-rule:test/fake.ts", "rule": "test-rule", "target": "test/fake.ts:1"}]
	gate.decision == "fail" with input as object.union(clean, {"secrets": s})
}

# --- fail-closed --------------------------------------------------------
test_missing_report_fails if {
	inp := object.union(object.remove(clean, ["reports"]), {"reports": {"sast": true}})
	gate.decision == "fail" with input as inp
}

test_empty_input_fails if {
	gate.decision == "fail" with input as {}
}

# --- precedence: fail wins over quarantine ------------------------------
test_fail_overrides_quarantine if {
	d := object.union(clean.dependencies, {"typosquat_suspects": [{"name": "crossenv", "similar_to": "cross-env", "distance": 1}]})
	inp := object.union(clean, {"dependencies": d, "vulnerabilities": [log4shell]})
	gate.decision == "fail" with input as inp
}
