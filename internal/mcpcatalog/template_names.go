package mcpcatalog

import (
	"context"
	"time"
)

const resourceTemplateNamesRequestID = 5

// ReadResourceTemplateNames projects safe display names from one response.
// It never expands a template, supplies parameters or requests content.
func ReadResourceTemplateNames(ctx context.Context, port string) ([]string, bool, error) {
	call, close, err := openCatalog(port)
	if err != nil {
		return nil, false, err
	}
	defer close()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var page resourceTemplateNamesPage
	if err := call(ctx, resourceTemplateNamesRequestID, "", &page); err != nil {
		return nil, false, err
	}
	if ctx.Err() != nil {
		return nil, false, errReply
	}
	return page.names, page.limited, nil
}
