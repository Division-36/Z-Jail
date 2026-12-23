{
  description = "Z-Jail — multi-layer sandbox for native code on Linux";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.stdenv.mkDerivation {
            pname = "zjail";
            version = "1.2.0";
            src = ./.;
            nativeBuildInputs = [ pkgs.gcc pkgs.gnumake ];
            buildPhase = ''
              make STATIC=0
            '';
            installPhase = ''
              make install DESTDIR=$out PREFIX=
              install -Dm644 LICENSE $out/share/licenses/zjail/LICENSE
            '';
            meta = {
              description = "Multi-layer sandbox for native code execution on Linux";
              homepage = "https://github.com/Division-36/Z-Jail";
              license = pkgs.lib.licenses.mit;
              mainProgram = "z_jail";
              platforms = [ "x86_64-linux" ];
            };
          };
        }
      );
    };
}
