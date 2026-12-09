# Read GitHub and Prow data for repository checks.

# The repository's default branch, unless RSC_BASE_REF pins one.
rsc_default_branch() {
  if [[ -n "${RSC_BASE_REF:-}" ]]; then echo "${RSC_BASE_REF}"; else gh api "repos/$1" --jq .default_branch; fi
}

# Run a command, retrying a few times: GitHub's API returns transient 5xx
# (e.g. HTTP 502/504) on heavy GraphQL queries, and sometimes a truncated
# response ("unexpected end of JSON input") or a dropped connection. Anything else,
# 4xx included, fails at once.
rsc_retry() {
  local attempt out rc=0 errf
  errf="$(mktemp)"
  for attempt in 1 2 3; do
    # Capture the status on the same line: `rc=$?` after an `if` reads 0.
    out="$("$@" 2>"${errf}")" && { rm -f "${errf}"; printf '%s' "${out}"; return 0; }
    rc=$?
    grep -q -E 'HTTP 5[0-9][0-9]|unexpected end of JSON input|unexpected EOF|connection reset|i/o timeout|TLS handshake timeout' "${errf}" || break
    sleep $((attempt * 2))
  done
  cat "${errf}" >&2
  rm -f "${errf}"
  return "${rc}"
}

# Prow's Tide merge requirements for a repository, normalized (see
# prow_tide_gate.py), read from the Prow config repo (openshift/release).
# A missing config file means "no Tide gate"; any other failure (auth, rate
# limit, 5xx) is an error, never "no gate".
RSC_PROW_CONFIG_REPO="${RSC_PROW_CONFIG_REPO:-openshift/release}"
RSC_PROW_CONFIG_DIR="${RSC_PROW_CONFIG_DIR:-core-services/prow/02_config}"

rsc_prow_config_file() {
  local path="$1" errf out
  errf="$(mktemp)"
  if out="$(rsc_retry gh api "repos/${RSC_PROW_CONFIG_REPO}/contents/${path}" -H 'Accept: application/vnd.github.raw' 2>"${errf}")"; then
    printf '%s' "${out}"
  elif grep -q "HTTP 404" "${errf}"; then
    :
  else
    cat "${errf}" >&2; rm -f "${errf}"; return 1
  fi
  rm -f "${errf}"
}

rsc_tide_gate() {
  local repo="$1" branch="$2" owner="${1%%/*}" name="${1##*/}" tmp files=() cfg path gate
  tmp="$(mktemp -d)"
  for path in "${RSC_PROW_CONFIG_DIR}/${owner}/${name}/_prowconfig.yaml" "${RSC_PROW_CONFIG_DIR}/${owner}/_prowconfig.yaml"; do
    cfg="$(rsc_prow_config_file "${path}")" || { rm -rf "${tmp}"; return 1; }
    if [[ -n "${cfg}" ]]; then
      printf '%s\n' "${cfg}" >"${tmp}/${#files[@]}.yaml"
      files+=("${tmp}/${#files[@]}.yaml")
    fi
  done
  gate="$(python3 "${RSC_ROOT}/collectors/github/prow_tide_gate.py" "${repo}" "${branch}" "${files[@]}")" || { rm -rf "${tmp}"; return 1; }
  rm -rf "${tmp}"
  printf '%s' "${gate}"
}

# A branch that GitHub explicitly identifies as unprotected returns null.
rsc_branch_protection() {
  local repo="$1" branch="$2" raw errf
  branch="$(jq -nr --arg branch "${branch}" '$branch | @uri')" || return 1
  errf="$(mktemp)"
  if raw="$(rsc_retry gh api "repos/${repo}/branches/${branch}/protection" 2>"${errf}")"; then
    printf '%s' "${raw}"
  elif grep -q "Branch not protected" "${errf}"; then
    printf 'null'
  else
    cat "${errf}" >&2
    rm -f "${errf}"
    return 1
  fi
  rm -f "${errf}"
}

rsc_required_checks() {
  local raw
  raw="$(rsc_branch_protection "$1" "$2")" || return 1
  jq -c '{protected: (. != null),
          contexts: ([(.required_status_checks.contexts // [])[],
                      ((.required_status_checks.checks // [])[] | .context)] | unique)}' <<<"${raw}"
}

rsc_fill_contexts() {
  local owner="$1" name="$2" raw="$3" idx oid after more n page
  local path='.commits.nodes[0].commit.statusCheckRollup.contexts'
  for idx in $(jq -r "to_entries[] | select(.value${path}.pageInfo.hasNextPage == true) | .key" <<<"${raw}"); do
    oid="$(jq -r ".[${idx}].commits.nodes[0].commit.oid" <<<"${raw}")" || return 1
    after="$(jq -r ".[${idx}]${path}.pageInfo.endCursor" <<<"${raw}")" || return 1
    more=true
    n=0
    while [[ "${more}" == true && "${n}" -lt "${RSC_CONTEXT_PAGES_MAX:-4}" ]]; do
      page="$(rsc_retry gh api graphql -f query='
        query($owner: String!, $name: String!, $oid: GitObjectID!, $after: String) {
          repository(owner: $owner, name: $name) {
            object(oid: $oid) { ... on Commit { statusCheckRollup {
              contexts(first: 100, after: $after) {
                pageInfo { hasNextPage endCursor }
                nodes { __typename ... on StatusContext { context state } ... on CheckRun { name conclusion status } }
              } } } }
          }
        }' -f owner="${owner}" -f name="${name}" -f oid="${oid}" -f after="${after}")" || return 1
      jq -e '.data.repository.object.statusCheckRollup.contexts != null and (.errors | not)' <<<"${page}" >/dev/null || return 1
      raw="$(jq --argjson i "${idx}" --argjson p "${page}" '
        .[$i].commits.nodes[0].commit.statusCheckRollup.contexts |=
          (.nodes += $p.data.repository.object.statusCheckRollup.contexts.nodes
           | .pageInfo = $p.data.repository.object.statusCheckRollup.contexts.pageInfo)' <<<"${raw}")" || return 1
      more="$(jq -r '.data.repository.object.statusCheckRollup.contexts.pageInfo.hasNextPage' <<<"${page}")"
      after="$(jq -r '.data.repository.object.statusCheckRollup.contexts.pageInfo.endCursor' <<<"${page}")"
      n=$((n + 1))
    done
  done
  printf '%s' "${raw}"
}

# Read commit statuses when the check runs endpoint is unavailable.
rsc_rest_contexts() {
  local repo="$1" raw="$2" start="$3" end="$4" idx oid st
  for idx in $(jq -r --arg s "${start}" --arg e "${end}" 'to_entries[] | select(.value.mergedAt >= $s and .value.mergedAt < $e) | .key' <<<"${raw}"); do
    oid="$(jq -r ".[${idx}].commits.nodes[0].commit.oid // empty" <<<"${raw}")" || return 1
    [[ -n "${oid}" ]] || continue
    st="$(rsc_retry gh api "repos/${repo}/commits/${oid}/status?per_page=100")" || return 1
    jq -e '.statuses != null' <<<"${st}" >/dev/null || return 1
    raw="$(jq --argjson i "${idx}" --argjson s "${st}" '
      .[$i].commits.nodes[0].commit.statusCheckRollup.contexts =
        {pageInfo: {hasNextPage: (($s.total_count // 0) > ($s.statuses | length)), endCursor: null},
         nodes: [$s.statuses[] | {__typename: "StatusContext", context: .context, state: (.state | ascii_upcase)}]}' <<<"${raw}")" || return 1
  done
  printf '%s' "${raw}"
}

rsc_merged_pulls() {
  local repo="$1" base_ref="$2" start="$3" end="$4" owner="${1%%/*}" name="${1##*/}"
  local after="" page raw="[]" pages=0 mode=graphql errf rollup_fields runs_readable=true
  local query='
      query($owner: String!, $name: String!, $baseRefName: String!, $after: String) {
        repository(owner: $owner, name: $name) {
          pullRequests(states: MERGED, baseRefName: $baseRefName, first: 50, after: $after,
                        orderBy: {field: UPDATED_AT, direction: DESC}) {
            pageInfo { hasNextPage endCursor }
            nodes {
              number
              mergedAt
              updatedAt
              author { login __typename }
              mergedBy { login }
              labels(first: 50) { nodes { name } }
              latestOpinionatedReviews(first: 50) { nodes { state author { login __typename } } }
              comments(first: 100) { pageInfo { hasNextPage } nodes { author { login __typename } body createdAt } }
              reviews(first: 50) { pageInfo { hasNextPage } nodes { author { login __typename } body submittedAt } }
              commits(last: 1) { nodes { commit { oid statusCheckRollup { __ROLLUP__ } } } }
              allCommits: commits(first: 100) { totalCount nodes { commit { author { user { login } } signature { isValid } } } }
            }
          }
        }
      }'
  rollup_fields='state contexts(first: 100) {
                pageInfo { hasNextPage endCursor }
                nodes { __typename ... on StatusContext { context state } ... on CheckRun { name conclusion status } }
              }'
  errf="$(mktemp)"

  # Pages are ordered by UPDATED_AT (GitHub has no MERGED_AT sort). Keep going
  # until a page reaches PRs last updated before the day began, so a busy repo is
  # not silently truncated. A PR merged on the day was updated on or after its start.
  while :; do
    local args=(-f owner="${owner}" -f name="${name}" -f baseRefName="${base_ref}")
    [[ -n "${after}" ]] && args+=(-f after="${after}")
    if ! page="$(rsc_retry gh api graphql -f query="${query//__ROLLUP__/${rollup_fields}}" "${args[@]}" 2>"${errf}")"; then
      if [[ "${mode}" == graphql ]] && grep -q "Resource not accessible" "${errf}"; then
        # Contexts are forbidden for this token (private repository): use REST statuses.
        mode=rest
        runs_readable=false
        rollup_fields="state"
        continue
      fi
      cat "${errf}" >&2
      rm -f "${errf}"
      return 1
    fi
    # A GraphQL error (e.g. no access) can still exit 0 from gh; treat it as failure.
    jq -e '.data.repository != null and (.errors | not)' <<<"${page}" >/dev/null || return 1
    raw="$(jq -s '.[0] + .[1].data.repository.pullRequests.nodes' <(echo "${raw}") <(echo "${page}"))" || return 1
    pages=$((pages + 1))
    jq -e '.data.repository.pullRequests.pageInfo.hasNextPage' <<<"${page}" >/dev/null || break
    jq -e --arg c "${start}" '[.data.repository.pullRequests.nodes[].updatedAt] | (length > 0 and min >= $c)' <<<"${page}" >/dev/null || break
    [[ "${pages}" -lt 20 ]] || { echo "more than 20 pages of merged PRs" >&2; return 1; }
    after="$(jq -r '.data.repository.pullRequests.pageInfo.endCursor' <<<"${page}")"
  done

  rm -f "${errf}"
  if [[ "${mode}" == rest ]]; then
    raw="$(rsc_rest_contexts "${repo}" "${raw}" "${start}" "${end}")" || return 1
  else
    raw="$(rsc_fill_contexts "${owner}" "${name}" "${raw}")" || return 1
  fi

  jq -c --argjson readable "${runs_readable}" '{pulls: ., runs_readable: $readable}' <<<"${raw}"
}
