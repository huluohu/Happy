package cloudstorage

import "context"

type baiduPairStep struct {
	Name      string `json:"name"`
	Direction string `json:"direction"`
	State     string `json:"state"`
}
type baiduPairReceipt struct {
	Uploaded, Imported, Kept int
	Steps                    []baiduPairStep
}

// Adapters report "verified" only after proving the transfer durably landed,
// "kept" for a target now known to exist, "not-started" for an admission failure,
// or "unknown" if the mutation might already have happened. Never compensate
// a known write or erase its outcome because a later adapter fails.
func runBaiduPair(ctx context.Context, p baiduPairPlan, authorize func(context.Context) error,
	upload func(context.Context, baiduPairLocal) (string, error),
	save func(context.Context, Entry) (string, error),
) (r baiduPairReceipt, err error) {
	r.Kept = p.kept
	for _, row := range p.upload {
		r.Steps = append(r.Steps, baiduPairStep{row.name, "upload", "not-started"})
	}
	for _, row := range p.imports {
		r.Steps = append(r.Steps, baiduPairStep{row.Name, "import", "not-started"})
	}
	if authorize == nil || upload == nil || save == nil {
		return r, ErrInvalid
	}
	for i := range r.Steps {
		if err = ctx.Err(); err != nil {
			return r, err
		}
		if err = authorize(ctx); err != nil {
			return r, err
		}
		var status string
		var writeErr error
		if i < len(p.upload) {
			status, writeErr = upload(ctx, p.upload[i])
		} else {
			status, writeErr = save(ctx, p.imports[i-len(p.upload)])
		}
		switch status {
		case "verified":
			if i < len(p.upload) {
				r.Uploaded++
			} else {
				r.Imported++
			}
		case "kept":
			r.Kept++
		case "not-started", "unknown":
			if writeErr == nil {
				writeErr = ErrIncomplete
			}
		default:
			status = "unknown"
			if writeErr == nil {
				writeErr = ErrIncomplete
			}
		}
		r.Steps[i].State = status
		if writeErr != nil {
			return r, writeErr
		}
	}
	return r, nil
}
