import "time"

check:        "aws-network-zone-filter-rules"
target:       #Text
collected_at: time.Time
regions: [...#Region]
expected: {zones: [...#Zone], flows: [...#Flow], provenance: #Provenance}

#Text: string & !=""
#Cidr: string & =~"^[0-9]{1,3}(\\.[0-9]{1,3}){3}/[0-9]{1,2}$"
#Region: {
	region: #Text
	zones: [...#Instance]
}
#Instance: {
	zone:     #Text
	instance: #Text
	members: [...#Member]
	acls: [...#Acl]
}
#Member: {subnet: #Text, cidr: #Cidr, cluster_tagged: bool}
#Acl: {
	id:      #Text
	default: bool
	associated: [...#Text]
	ingress: [...#Rule]
	egress: [...#Rule]
	excluded_rules: int & >=0
}
// Rule 32767 is the non-configurable final deny and is excluded by the collector.
#Rule: {number: int & >=1 & <32767, action: "allow" | "deny", protocol: #Text, cidr: #Cidr}
// A zone is discovered by tag and reconciled against declared counts, or declared as
// fixed ranges when it cannot be discovered in this account.
#Zone: #TagZone | #CidrZone
#TagZone: {
	id:     #Text
	zone:   #Text
	select: "subnet-tag"
	tag:    #Text
	instances: int & >=0
	members:   int & >=1
	region:    null | #Text
}
#CidrZone: {
	id:     #Text
	zone:   #Text
	select: "cidr"
	cidrs: [#Cidr, ...#Cidr]
	region: null | #Text
}
#Flow: {
	id:        #Text
	from:      #Text
	to:        #Text
	instances: "same" | "different" | "any"
	expect:    "allow" | "deny"
	// Only flows this check implements are evaluated; others are carried for other checks.
	enforced_by: #Text
	region:      null | #Text
}
#Provenance: {local: true, file: #Text} | {repository: #Text, path: #Text, branch: #Text, revision: #Text, blob: #Text}
