#!/usr/bin/env bash

set -euo pipefail

: "${APPLE_CODESIGN:=/usr/bin/codesign}"
: "${OUR_SIGTOOL:=$(dirname "$0")/../sigtool}"
: "${OUR_CODESIGN:=$(dirname "$0")/../codesign}"

mkdir -p resigned tmp apple_signed

archs=(arm64-darwin x86_64-darwin)

# Thins
for arch in "${archs[@]}"; do
  out=tmp/test.$arch
  if ! [ -e "$out" ]; then
    cc -target "$arch" -o "$out" -DMESSAGE="\"$arch\"" main.c
  fi
  files+=("$out")
done

# Thin dylib for nested-bundle tests
if ! [ -e tmp/libnested.dylib ]; then
  cc -dynamiclib -o tmp/libnested.dylib lib.c
  # cc ad-hoc signs by default; start from an unsigned file
  $APPLE_CODESIGN --remove-signature tmp/libnested.dylib
fi

# Fat
lipo -create "${files[@]}" -output tmp/test
files+=(tmp/test)

failures=()

resign() {
  local input=$1

  local name
  name=$(basename "$input")
  local out=resigned/$name

  echo "Re-signing and checking: $name"

  allocate_archs=()
  while read -r arch sigsize; do
    sigsize=$(( ((sigsize + 15) / 16) * 16 + 1024 ))
    allocate_archs+=(-a "$arch" "$sigsize")
  done < <($OUR_SIGTOOL --file "$input" size)

  codesign_allocate -i "$input" "${allocate_archs[@]}" -o "$out"
  $OUR_SIGTOOL --identifier "$name" --file "$out" inject

  # This must be actual codesign
  if $APPLE_CODESIGN --verify -vvv "$out"; then
    echo "OK: $name"
  else
    echo "FAIL: $name"
    failures+=("$name")
  fi

  echo
}

resign_with_der_entitlements() {
  local input=$1
  local entitlements=$2

  local name
  name=$(basename "$input").der
  local out=resigned/$name

  echo "Re-signing with DER entitlements and checking: $name"

  allocate_archs=()
  while read -r arch sigsize; do
    sigsize=$(( ((sigsize + 15) / 16) * 16 + 1024 ))
    allocate_archs+=(-a "$arch" "$sigsize")
  done < <($OUR_SIGTOOL --file "$input" --entitlements "$entitlements" \
                   --generate-entitlement-der size)

  codesign_allocate -i "$input" "${allocate_archs[@]}" -o "$out"
  $OUR_SIGTOOL --identifier "$name" --file "$out" \
          --entitlements "$entitlements" --generate-entitlement-der inject

  local fail=0

  # The real codesign must accept the signature.
  if ! $APPLE_CODESIGN --verify -vvv "$out"; then
    echo "FAIL: codesign --verify rejected $name"
    fail=1
  fi

  # codesign -d must parse our DER blob and round-trip the keys.
  local parsed
  parsed=$($APPLE_CODESIGN -d --entitlements - "$out" 2>/dev/null || true)
  for key in com.apple.security.cs.allow-jit com.example.string com.example.nested; do
    if ! grep -q "$key" <<<"$parsed"; then
      echo "FAIL: codesign -d --entitlements missing key '$key' for $name"
      fail=1
    fi
  done

  if [ "$fail" -eq 0 ]; then
    echo "OK: $name"
  else
    failures+=("$name")
  fi

  echo
}

# Build an app bundle exercising the nested-bundle code paths, sign it with
# our codesign, and require Apple's codesign to accept it with --deep --strict.
# Covers: nested framework (with Versions/Current symlink layout and a
# symlinked header and a top-level helper app), nested .xpc, loose dylib under
# Frameworks/, Mach-O files in an ordinary Frameworks/hs container, symlinked
# resources, .lproj with locversion.plist, .DS_Store, PkgInfo.
write_info_plist() {
  local path=$1 id=$2 exec=$3
  cat > "$path" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>$id</string>
  <key>CFBundleExecutable</key><string>$exec</string>
</dict></plist>
EOF
}

make_codeless_bundle() {
  local c=$1/Contents
  mkdir -p "$c/Resources"
  cat > "$c/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.resources</string>
  <key>CFBundlePackageType</key><string>BNDL</string>
</dict></plist>
EOF
  echo data > "$c/Resources/data.txt"
}

check_codeless_bundle() {
  local name=Fixture.bundle
  local bundle=resigned/$name
  local c=$bundle/Contents

  echo "Signing codeless bundle and checking: $name"
  rm -rf "$bundle"
  make_codeless_bundle "$bundle"

  local fail=0
  local info
  # Swift Build passes entitlements even for targets with only resources.
  if ! "$OUR_CODESIGN" --force --sign - --entitlements entitlements.plist \
      --timestamp=none --generate-entitlement-der "$bundle"; then
    echo "FAIL: our codesign failed on $name"
    fail=1
  elif ! "$APPLE_CODESIGN" --verify --strict -vvv "$bundle"; then
    echo "FAIL: codesign --verify --strict rejected $name"
    fail=1
  elif ! info=$("$APPLE_CODESIGN" -dvv "$bundle" 2>&1) ||
       ! grep -Fxq 'Identifier=com.example.resources' <<<"$info"; then
    echo "FAIL: incorrect identifier for $name"
    fail=1
  fi

  if [ "$fail" -eq 0 ]; then
    if "$OUR_CODESIGN" -s - "$bundle" 2>/dev/null; then
      echo "FAIL: replaced an existing signature without --force"
      fail=1
    fi

    echo changed > "$c/Resources/data.txt"
    if "$APPLE_CODESIGN" --verify --strict "$bundle" 2>/dev/null; then
      echo "FAIL: modified resource passed verification"
      fail=1
    fi
  fi

  if ! "$OUR_CODESIGN" -f -s - -i com.example.custom -o runtime "$bundle"; then
    echo "FAIL: runtime signing failed on $name"
    fail=1
  elif ! "$OUR_CODESIGN" -f -s - --preserve-metadata=identifier,flags,entitlements "$bundle"; then
    echo "FAIL: preserving metadata failed on $name"
    fail=1
  elif ! "$APPLE_CODESIGN" --verify --strict "$bundle"; then
    echo "FAIL: codesign rejected re-signed $name"
    fail=1
  elif ! info=$("$APPLE_CODESIGN" -dvv "$bundle" 2>&1) ||
       ! grep -Fxq 'Identifier=com.example.custom' <<<"$info" ||
       ! grep -q 'flags=.*runtime' <<<"$info"; then
    echo "FAIL: identifier or runtime flag not preserved for $name"
    fail=1
  else
    echo >> "$c/Info.plist"
    if "$APPLE_CODESIGN" --verify --strict "$bundle" 2>/dev/null; then
      echo "FAIL: modified Info.plist passed verification"
      fail=1
    fi
  fi

  # Replacing an Apple multi-digest signature must drop its alternate CodeDirectory.
  if ! "$APPLE_CODESIGN" -f -s - --digest-algorithm=sha256,sha384 "$bundle" ||
     ! "$APPLE_CODESIGN" --verify --strict "$bundle"; then
    echo "FAIL: could not create a multi-digest signature for $name"
    fail=1
  elif ! "$OUR_CODESIGN" -f -s - "$bundle" ||
       ! "$APPLE_CODESIGN" --verify --strict "$bundle"; then
    echo "FAIL: replacing the multi-digest signature failed for $name"
    fail=1
  fi

  write_info_plist "$c/Info.plist" com.example.resources Missing
  if "$OUR_CODESIGN" -f -s - "$bundle" 2>/dev/null; then
    echo "FAIL: signed a bundle with a missing declared executable"
    fail=1
  fi

  if [ "$fail" -eq 0 ]; then
    echo "OK: $name"
  else
    failures+=("$name")
  fi

  echo
}

make_bundle_fixture() {
  local app=$1
  rm -rf "$app"
  local c=$app/Contents

  mkdir -p "$c/MacOS" "$c/Resources/en.lproj" "$c/Resources/Base.lproj"
  # cc ad-hoc signs its output on arm64; the fixture must start unsigned.
  cp tmp/test "$c/MacOS/Nested"
  $APPLE_CODESIGN --remove-signature "$c/MacOS/Nested"
  write_info_plist "$c/Info.plist" com.example.nested Nested
  printf 'APPL????' > "$c/PkgInfo"
  echo data > "$c/Resources/data.txt"
  ln -s data.txt "$c/Resources/link.txt"
  echo s > "$c/Resources/en.lproj/Localizable.strings"
  echo lv > "$c/Resources/en.lproj/locversion.plist"
  echo b > "$c/Resources/Base.lproj/Main.strings"
  echo ds > "$c/Resources/.DS_Store"
  echo v > "$c/version.plist"

  # Nested framework with the conventional symlink layout
  local fw=$c/Frameworks/Foo.framework
  mkdir -p "$fw/Versions/A/Resources" "$fw/Versions/A/Headers"
  cp tmp/libnested.dylib "$fw/Versions/A/Foo"
  write_info_plist "$fw/Versions/A/Resources/Info.plist" com.example.foo Foo
  echo h > "$fw/Versions/A/Headers/foo.h"
  ln -s foo.h "$fw/Versions/A/Headers/link.h"
  ln -s A "$fw/Versions/Current"
  ln -s Versions/Current/Foo "$fw/Foo"
  ln -s Versions/Current/Resources "$fw/Resources"

  # Framework versions may embed top-level helper bundles (as Sparkle does).
  local updater=$fw/Versions/A/Updater.app/Contents
  mkdir -p "$updater/MacOS" "$updater/Resources"
  cp tmp/test.arm64-darwin "$updater/MacOS/Updater"
  $APPLE_CODESIGN --remove-signature "$updater/MacOS/Updater"
  write_info_plist "$updater/Info.plist" com.example.foo.updater Updater
  echo status > "$updater/Resources/status.txt"

  # Loose dylib directly under Frameworks/
  cp tmp/libnested.dylib "$c/Frameworks/libnested.dylib"

  # Ordinary directories below nested-code roots are containers, not bundles.
  # Their code descendants are sealed individually in the outer bundle.
  mkdir -p "$c/Frameworks/hs"
  cp tmp/test "$c/Frameworks/hs/hs"
  $APPLE_CODESIGN --remove-signature "$c/Frameworks/hs/hs"
  cp tmp/libnested.dylib "$c/Frameworks/hs/libextension.dylib"
  ln -s libextension.dylib "$c/Frameworks/hs/libalias.dylib"

  # Second Mach-O binary and a shell script next to the main executable
  cp tmp/libnested.dylib "$c/MacOS/helper"
  printf '#!/bin/sh\necho x\n' > "$c/MacOS/script.sh"
  chmod +x "$c/MacOS/script.sh"

  make_codeless_bundle "$c/PlugIns/Fixture.bundle"

  # Nested XPC service
  local xpc=$c/XPCServices/Svc.xpc
  mkdir -p "$xpc/Contents/MacOS" "$xpc/Contents/Resources"
  cp tmp/test.arm64-darwin "$xpc/Contents/MacOS/Svc"
  $APPLE_CODESIGN --remove-signature "$xpc/Contents/MacOS/Svc"
  write_info_plist "$xpc/Contents/Info.plist" com.example.svc Svc
  echo x > "$xpc/Contents/Resources/x.txt"
}

check_bundle() {
  local name=Nested.app
  local app=resigned/$name

  echo "Signing nested bundle and checking: $name"
  make_bundle_fixture "$app"

  local fail=0
  local info
  if ! $OUR_CODESIGN -s - "$app"; then
    echo "FAIL: our codesign failed on $name"
    fail=1
  elif ! $APPLE_CODESIGN --verify --deep --strict -vvv "$app"; then
    echo "FAIL: codesign --verify --deep --strict rejected $name"
    fail=1
  fi

  # Re-signing the app must also propagate runtime to its codeless plug-in.
  if [ "$fail" -eq 0 ]; then
    if ! "$OUR_CODESIGN" -f -s - -o runtime "$app"; then
      echo "FAIL: runtime signing failed on $name"
      fail=1
    elif ! "$APPLE_CODESIGN" --verify --deep --strict "$app"; then
      echo "FAIL: codesign rejected re-signed $name"
      fail=1
    elif ! info=$("$APPLE_CODESIGN" -dvv "$app/Contents/PlugIns/Fixture.bundle" 2>&1) ||
         ! grep -q 'flags=.*runtime' <<<"$info"; then
      echo "FAIL: missing runtime flag on codeless plug-in in $name"
      fail=1
    fi
  fi

  # Nested components must carry their own identifiers, and the outer seal
  # must record them as cdhash entries rather than plain file hashes.
  if [ "$fail" -eq 0 ]; then
    local cr=$app/Contents/_CodeSignature/CodeResources
    for entry in Frameworks/Foo.framework Frameworks/libnested.dylib \
                 Frameworks/hs/hs Frameworks/hs/libextension.dylib \
                 XPCServices/Svc.xpc PlugIns/Fixture.bundle MacOS/helper; do
      if ! grep -A2 "<key>$entry</key>" "$cr" | grep -q '<key>cdhash</key>'; then
        echo "FAIL: no cdhash entry for $entry in $name"
        fail=1
      fi
    done
    if ! grep -q '<key>Resources/link.txt</key>' "$cr"; then
      echo "FAIL: symlink Resources/link.txt not sealed in $name"
      fail=1
    fi
    if ! grep -A2 '<key>Frameworks/hs/libalias.dylib</key>' "$cr" | grep -q '<key>symlink</key>'; then
      echo "FAIL: nested-code container symlink not sealed in $name"
      fail=1
    fi
    if grep -q 'locversion.plist</key>' "$cr"; then
      echo "FAIL: locversion.plist should be omitted from $name"
      fail=1
    fi
    # Extra Mach-O binaries must carry their own valid signature; plain
    # scripts next to the binary stay sealed by hash.
    if ! $APPLE_CODESIGN --verify --strict "$app/Contents/MacOS/helper"; then
      echo "FAIL: MacOS/helper is not validly signed in $name"
      fail=1
    fi
    for code in "$app/Contents/Frameworks/hs/hs" \
                "$app/Contents/Frameworks/hs/libextension.dylib"; do
      if ! $APPLE_CODESIGN --verify --strict "$code"; then
        echo "FAIL: $code is not validly signed"
        fail=1
      fi
    done
    if ! grep -A2 '<key>MacOS/script.sh</key>' "$cr" | grep -q '<key>hash2</key>'; then
      echo "FAIL: no hash2 entry for MacOS/script.sh in $name"
      fail=1
    fi
    for pair in "$app:com.example.nested" \
                "$app/Contents/Frameworks/Foo.framework:com.example.foo" \
                "$app/Contents/Frameworks/Foo.framework/Versions/A/Updater.app:com.example.foo.updater" \
                "$app/Contents/XPCServices/Svc.xpc:com.example.svc"; do
      local path=${pair%%:*} id=${pair##*:}
      # Capture first: grep -q closing the pipe early trips pipefail.
      info=$($APPLE_CODESIGN -dvvv "$path" 2>&1)
      if ! grep -q "^Identifier=$id\$" <<<"$info"; then
        echo "FAIL: $path does not have identifier $id"
        fail=1
      fi
    done
    local fwcr=$app/Contents/Frameworks/Foo.framework/Versions/A/_CodeSignature/CodeResources
    if ! grep -A2 '<key>Updater.app</key>' "$fwcr" | grep -q '<key>cdhash</key>'; then
      echo "FAIL: no cdhash entry for framework helper app in $name"
      fail=1
    fi
    if grep -q 'Updater.app/Contents/' "$fwcr"; then
      echo "FAIL: framework helper app contents sealed as ordinary resources in $name"
      fail=1
    fi
  fi

  if [ "$fail" -eq 0 ]; then
    echo "OK: $name"
  else
    failures+=("$name")
  fi

  echo
}

for f in "${files[@]}"; do
  resign "$f"
done

for f in "${files[@]}"; do
  resign_with_der_entitlements "$f" entitlements.plist
done

check_codeless_bundle
check_bundle

if [ "${#failures[@]}" -eq 0 ]; then
  exit 0
else
  echo "Failed: ${failures[*]}"
  exit 1
fi
