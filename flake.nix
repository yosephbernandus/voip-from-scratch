{
  description = "Zero-dependency VoIP server in Go — WebSocket, SIP, WebRTC signaling from raw bytes";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    process-compose-flake.url = "github:Platonic-Systems/process-compose-flake";
  };

  outputs = {
    nixpkgs,
    flake-utils,
    process-compose-flake,
    ...
  }:
    flake-utils.lib.eachDefaultSystem (system: let
      pkgs = import nixpkgs {inherit system;};
    in {
      # Dev shell with all tools needed for local development
      devShells.default = pkgs.mkShell {
        packages = [
          pkgs.go
          pkgs.mkcert
          pkgs.process-compose
          pkgs.nodejs # for testing WebSocket with the `ws` package
        ];

        shellHook = ''
          # Initialize mkcert's local CA if not already done.
          # mkcert -install adds a local CA to the system trust store so that
          # browsers trust certificates we generate — no more self-signed cert
          # warnings or WebSocket connection failures.
          if ! mkcert -CAROOT > /dev/null 2>&1 || [ ! -f "$(mkcert -CAROOT)/rootCA.pem" ]; then
            echo "📦 Installing mkcert local CA (one-time setup)..."
            mkcert -install
          fi

          # Generate localhost certs if they don't exist yet
          if [ ! -f certs/localhost.pem ]; then
            echo "🔐 Generating localhost TLS certificates..."
            mkdir -p certs
            mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem \
              localhost 127.0.0.1 ::1
          fi

          echo ""
          echo "voip-from-scratch dev environment ready"
          echo "  Run:  process-compose up --no-server"
          echo "  Open: https://localhost:8443?user=yoseph"
          echo ""
        '';
      };

      # process-compose configuration for running all services
      packages.default = pkgs.writeShellScriptBin "voip-server" ''
        exec ${pkgs.go}/bin/go run ./cmd/server "$@"
      '';
    });
}
