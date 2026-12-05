# Downloads from the enrolled folder library

The Files page downloads the selected file from the current folder. A connection break after receiving some bytes can be resumed within the same in-progress download. The page keeps only that request's bounded prefix in memory and asks for the remaining interval from the same file revision. It accepts only an exact matching partial response and verifies the complete SHA-256 before allowing a save. A page refresh, sign-out, user cancellation, or unavailable session does not retain a partial download. This does not change upload behavior.

## Management HTTPS API

The existing POST /api/files/folders/download accepts the exact parent, file ID, revision and SHA-256 in its JSON body. Its successful attachment includes X-Happy-Folder-Validator for the selected representation.

GET /api/files/folders/download-range requires the same authenticated owner session and selection JSON as unpadded base64url in X-Happy-Folder-Download. It has no request body or query text. It accepts a single byte range, optionally with If-Range equal to the strong tag. With a matching range it returns 206, Content-Range, Content-Length, and the strong ETag. With no supported range or a mismatched If-Range it can return full 200; the client must not append a full response to previous bytes. Invalid or unsatisfiable byte ranges return 416. Stale file revision or digest is refused rather than selecting a different version. A client must validate status, exact offset, total size and strong tag before appending and verify the final file digest.

Both routes are private, no-store, same-origin management downloads. They retain the 16 MiB limit and existing file-account protections. Only one enrolled folder operation holds the native volume at once; a request resumed immediately after a disconnect may briefly receive files_busy. The Files page retries that specific read refusal at most twice before failing. It never retries a write. Multi-range requests and download continuation across browser restarts are not provided.
