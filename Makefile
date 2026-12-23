BIN := .build/approveops
SOURCES := $(wildcard Sources/ApproveOps/*.swift)
FLAGS := -swift-version 6 -warnings-as-errors -module-cache-path .build/modules

.PHONY: build typecheck lint test eval check
build: $(BIN)

$(BIN): $(SOURCES) Makefile
	@mkdir -p .build
	xcrun swiftc $(FLAGS) -O $(SOURCES) -o $@

typecheck:
	@mkdir -p .build
	xcrun swiftc $(FLAGS) -typecheck $(SOURCES)

lint:
	xcrun swift-format lint --strict --recursive Sources
	python3 -B -m tabnanny Tests

test: build
	python3 -B Tests/evaluate.py

eval: build
	python3 -B Tests/evaluate.py --report

check: typecheck lint test
