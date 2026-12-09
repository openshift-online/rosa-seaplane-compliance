check: "dependency-updates"
target: string & !=""
collected_at: #time
applicable: bool

#time: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
#update: {
    number: int & >0
    updater: string & !=""
    created_at: #time
    merged_at: #time | null
    open_weekdays?: int & >=0
}

source: {
    branch: string & !=""
    revision: string & =~"^[0-9a-f]{40}$"
    complete: bool
}
window: {start: #time, end: #time}
manifests: [...{path: string & !="", ecosystem: string & !="", digest: string & =~"^[0-9a-f]{64}$"}]
configured_updaters: [...{updater: string & !="", path: string & !=""}]
activity: {
    proposed: [...#update]
    merged: [...#update]
    complete: bool
}
queue: {
    open: [...(#update & {open_weekdays: int & >=0})]
    oldest: int & >0 | null
    complete: bool
}
review_weekdays: int & >0
problems: [...string]
