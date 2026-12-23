.PHONY: build check web console
web:
	cd web && npm ci --ignore-scripts && npm run typecheck && npm run lint && npm test && npm run build
console:
	cd console && npm ci --ignore-scripts && npm run typecheck && npm run lint && npm test && npm run format && npm run build
build: web console
	sh scripts/go.sh build -trimpath -o bin/happy ./cmd/happy
check:
	sh scripts/check.sh
