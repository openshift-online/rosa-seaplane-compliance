package checks.dependency_updates

import rego.v1

sample := {
	"check": "dependency-updates",
	"applicable": true,
	"source": {"complete": true},
	"manifests": [{"path": "requirements.txt"}],
	"configured_updaters": [{"updater": "one"}],
	"activity": {"complete": true, "proposed": [{"number": 7}], "merged": []},
	"queue": {"complete": true, "open": []},
	"review_weekdays": 2,
	"problems": [],
}

test_recent_proposal_satisfies_cadence if {
	result := deny with input as sample
	count(result) == 0
}

test_confirmed_old_queue_is_a_violation if {
	queue := {"complete": true, "open": [{"number": 5, "open_weekdays": 2}]}
	result := deny with input as object.union(sample, {"queue": queue})
	some denial in result
	endswith(denial, "[rule: dependency-updates.overdue]")
}

test_unread_activity_does_not_infer_stale_window if {
	activity := {"complete": false, "proposed": [], "merged": []}
	result := deny with input as object.union(sample, {"activity": activity})
	count(result) == 1
	some denial in result
	endswith(denial, "[rule: dependency-updates.evidence-unverified]")
}

test_no_manifests_has_no_activity_requirement if {
	activity := {"complete": true, "proposed": [], "merged": []}
	result := deny with input as object.union(sample, {"activity": activity, "manifests": []})
	count(result) == 0
}
