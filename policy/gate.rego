# Security gate policy (Policy-as-Code).
#
# Decision model D(x) in {pass, quarantine, fail}:
#   fail        if |deny|   > 0   (hard violation of the required security level)
#   quarantine  if |review| > 0   (needs human triage, release is held back)
#   pass        otherwise
#
# Each rule ID maps to a control (see docs/ISO27001-mapping.md):
#   SCA-*   ISO/IEC 27001:2022 A.8.8, A.8.28, NIST SSDF RV.1, PW.4
#   SBOM-*  A.5.21, A.8.30, NIST SSDF PS.3.2, EO 14028
#   SIGN-*  A.8.32, A.5.21, SLSA Build L2/L3, NIST SSDF PS.2
#   DEP-*   A.5.19-A.5.21, NIST SP 800-161 (dependency confusion / typosquatting)
#   SAST-*  A.8.28, A.8.29, NIST SSDF PW.7
#   IAC-*   A.8.9, A.8.27
#   SEC-*   A.8.24, A.5.17 (hard-coded secrets)
#   RPT-*   fail-closed: a missing scanner report is a violation
package devsecops.gate

import rego.v1

cfg := data.config

# Evaluation time: taken from input for reproducible experiments, else wall clock.
now_ns := time.parse_rfc3339_ns(input.evaluated_at) if {
	input.evaluated_at
} else := time.now_ns()

# ---------------------------------------------------------------- waivers --
# A waiver is a documented risk acceptance (ISO 27001 A.8.8 / risk treatment
# plan) with an owner and a hard expiry date.

# A waiver is bound to the exact finding, not to a rule or CVE as a whole:
#   vuln  -> CVE + package + version
#   sast  -> rule + file
#   iac   -> check ID + file
#   secret, typosquat -> the ID already names the file / package
required_scope := {"vuln": ["package", "version"], "sast": ["path"], "iac": ["target"], "secret": [], "typosquat": []}

active_waiver(kind, id, scope) if {
	some w in data.waivers
	w.kind == kind
	w.id == id
	every k in required_scope[kind] {
		object.get(w, ["scope", k], null) == scope[k]
	}
	time.parse_rfc3339_ns(w.expires) > now_ns
}

warn contains msg if {
	some w in data.waivers
	some k in required_scope[w.kind]
	not w.scope[k]
	msg := sprintf("WAIVER-SCOPE: %s %s has no '%s' and applies to nothing", [w.kind, w.id, k])
}

warn contains msg if {
	some w in data.waivers
	time.parse_rfc3339_ns(w.expires) <= now_ns
	msg := sprintf("WAIVER-EXPIRED: %s %s expired at %s (owner: %s)", [w.kind, w.id, w.expires, w.owner])
}

# -------------------------------------------------- fail-closed reporting --
required_reports := {"sast", "iac", "secrets", "dependencies", "vulnerabilities", "inventory"}

deny contains msg if {
	some r in required_reports
	not input.reports[r]
	msg := sprintf("RPT-001: report '%s' is missing, the gate fails closed", [r])
}

# EPSS is part of the high-risk predicate: if the lookup failed, the EPSS
# criterion was not evaluated and the artifact is held back (fail closed).
review contains "RPT-002: EPSS lookup failed, the EPSS criterion was not evaluated" if {
	input.epss_status == "failed"
}

# ------------------------------------------------------------ SCA / CVSS --
vulns := object.get(input, "vulnerabilities", [])

# High-risk = CVSS >= threshold OR EPSS >= threshold.
high_risk(v) if v.cvss >= cfg.cvss_threshold

high_risk(v) if v.epss >= cfg.epss_threshold

deny contains msg if {
	some v in vulns
	high_risk(v)
	v.fix_available
	not active_waiver("vuln", v.id, {"package": v["package"], "version": v.version})
	msg := sprintf("SCA-001: %s in %s@%s (CVSS %.1f, EPSS %.3f) has a fix in %s", [v.id, v["package"], v.version, v.cvss, v.epss, v.fixed_version])
}

review contains msg if {
	some v in vulns
	high_risk(v)
	not v.fix_available
	not active_waiver("vuln", v.id, {"package": v["package"], "version": v.version})
	msg := sprintf("SCA-002: %s in %s@%s (CVSS %.1f) has no fix yet, needs risk decision", [v.id, v["package"], v.version, v.cvss])
}

medium_count := count([v |
	some v in vulns
	v.cvss >= 4.0
	v.cvss < cfg.cvss_threshold
	not active_waiver("vuln", v.id, {"package": v["package"], "version": v.version})
])

review contains msg if {
	medium_count > cfg.max_medium
	msg := sprintf("SCA-003: %d medium vulnerabilities exceed the budget of %d", [medium_count, cfg.max_medium])
}

# ------------------------------------------------------------------ SBOM --
deny contains msg if {
	some fmt in cfg.sbom_formats
	not input.sbom.formats[fmt]
	msg := sprintf("SBOM-001: SBOM in %s format is missing or empty", [fmt])
}

deny contains msg if {
	input.sbom.coverage < cfg.sbom_coverage_min
	msg := sprintf("SBOM-002: SBOM coverage %.4f is below %.2f (%d of %d image packages missing)", [input.sbom.coverage, cfg.sbom_coverage_min, count(input.sbom.missing), input.sbom.inventory_size])
}

# ------------------------------------------------- signing / provenance --
deny contains "SIGN-001: image signature (Cosign keyless) is missing or does not verify" if {
	not input.signing.signature_verified
}

deny contains "SIGN-002: signed SBOM attestation (CycloneDX in-toto) is missing or does not verify" if {
	not input.signing.sbom_attestation_verified
}

deny contains "SIGN-003: SLSA build provenance is missing or does not verify" if {
	not input.signing.provenance_verified
}

# ------------------------------------------- dependency supply chain --
deps := object.get(input, "dependencies", {})

deny contains msg if {
	some p in object.get(deps, "untrusted_registry", [])
	msg := sprintf("DEP-001: %s resolves from untrusted registry %s (dependency confusion)", [p.name, p.host])
}

deny contains msg if {
	some p in object.get(deps, "internal_scope_public", [])
	msg := sprintf("DEP-002: internal package %s resolves from public registry %s (dependency confusion)", [p.name, p.host])
}

deny contains msg if {
	some p in object.get(deps, "missing_integrity", [])
	msg := sprintf("DEP-003: %s@%s has no sha512 integrity hash in the lockfile", [p.name, p.version])
}

review contains msg if {
	some s in object.get(deps, "typosquat_suspects", [])
	not active_waiver("typosquat", s.name, {})
	msg := sprintf("DEP-004: dependency '%s' is %d edit(s) away from popular package '%s' (possible typosquatting)", [s.name, s.distance, s.similar_to])
}

# ------------------------------------------------------------------ SAST --
sast_blocking := [f |
	some f in object.get(input, "sast", [])
	f.severity in cfg.sast_blocking_severities
	not active_waiver("sast", f.rule, {"path": split(f.location, ":")[0]})
]

review contains msg if {
	count(sast_blocking) > cfg.sast_max_blocking
	msg := sprintf("SAST-001: %d unwaived SAST findings of severity %v (first: %s at %s)", [count(sast_blocking), cfg.sast_blocking_severities, sast_blocking[0].rule, sast_blocking[0].location])
}

# ------------------------------------------------------- IaC / secrets --
deny contains msg if {
	some m in object.get(input, "iac", [])
	m.severity in {"HIGH", "CRITICAL"}
	not active_waiver("iac", m.id, {"target": m.target})
	msg := sprintf("IAC-001: %s (%s) in %s: %s", [m.id, m.severity, m.target, m.title])
}

deny contains msg if {
	some s in object.get(input, "secrets", [])
	not active_waiver("secret", s.id, {})
	msg := sprintf("SEC-001: hard-coded secret %s in %s", [s.rule, s.target])
}

# -------------------------------------------------------------- decision --
decision := "fail" if {
	count(deny) > 0
} else := "quarantine" if {
	count(review) > 0
} else := "pass"

result := {
	"decision": decision,
	"deny": sort([m | some m in deny]),
	"review": sort([m | some m in review]),
	"warnings": sort([m | some m in warn]),
	"metrics": {
		"vulnerabilities_total": count(vulns),
		"high_risk_fixable": count([v | some v in vulns; high_risk(v); v.fix_available]),
		"high_risk_unfixable": count([v | some v in vulns; high_risk(v); not v.fix_available]),
		"medium": medium_count,
		"sbom_coverage": object.get(input, ["sbom", "coverage"], 0),
		"sast_blocking": count(sast_blocking),
		"deny_count": count(deny),
		"review_count": count(review),
	},
}
