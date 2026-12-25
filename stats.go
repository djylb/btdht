package btdht

// Stats counts since New.
type Stats struct {
	Sent     uint64 // queries
	Answered uint64 // of them, refusals included
	Refused  uint64 // answers that were an error
	TimedOut uint64
	Dropped  uint64 // packets that answered no query
	Known    int    // nodes remembered, of both networks
}
