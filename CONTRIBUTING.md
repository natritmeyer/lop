# Contributing

Thanks for your interest in improving `lop`.

## Requirements

- macOS
- Xcode or the Command Line Tools (for `swiftc`)
- `make`

Confirm the Swift toolchain is available:

```sh
xcrun swiftc --version
```

## Clone

```sh
git clone https://github.com/natritmeyer/lop.git
cd lop
```

## Build

```sh
make            # release binary -> ./lop
make debug      # debug binary -> ./lop
make universal  # universal arm64 + x86_64 binary -> ./lop
```

`make universal` builds both architecture slices with `swiftc` and combines them
with `lipo`. `MACOS_MIN` sets the minimum deployment target (default `11.0`).

All `make` builds embed `Info.plist` in the executable
(`__TEXT,__info_plist`), so `--version` reads `CFBundleShortVersionString`
through `Bundle.main` even after the binary is copied elsewhere.

Run the build with:

```sh
make run        # equivalent to ./lop
```

## Make targets

| Target        | Action                                                          |
| ------------- | --------------------------------------------------------------- |
| `all`/`build` | Build the release binary (`./lop`)                              |
| `release`     | Build the release binary                                        |
| `debug`       | Build a debug binary                                            |
| `universal`   | Build a universal `arm64` + `x86_64` binary                     |
| `run`         | Build and run                                                   |
| `clean`       | Remove build outputs, `.DS_Store`, and stray compiler artifacts |
