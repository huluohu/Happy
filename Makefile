.PHONY: build check web
web:
	cd web && npm ci --ignore-scripts && npm run typecheck && npm run lint && npm test && npm run build
build: web
	sh scripts/go.sh build -trimpath -o bin/happy ./cmd/happy
check:
	sh scripts/check.sh
