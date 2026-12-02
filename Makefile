# Copyright (C) 2026 ZTONET Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

VERSION ?= 1.0.2
LDFLAGS := -s -w -X main.Version=$(VERSION)

.PHONY: all frontend backend build build-linux-amd64 build-linux-arm64 test clean

all: build

frontend:
	cd web && npm install && npm run build
	touch internal/web/dist/.gitkeep

backend:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o ztonet ./cmd/ztonet

build: frontend backend

build-linux-amd64: frontend
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ztonet-linux-amd64 ./cmd/ztonet

build-linux-arm64: frontend
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ztonet-linux-arm64 ./cmd/ztonet

test:
	go test -v -race ./...

clean:
	rm -rf ztonet dist internal/web/dist/*
	touch internal/web/dist/.gitkeep
