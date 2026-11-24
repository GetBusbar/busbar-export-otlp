#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# json.dumps(sys.argv[n]): ASCII JSON, UTF-8 decoding with surrogateescape for
# invalid argument bytes. This also works before the Rust checker can be built.
json_string() {
  printf '%s' "$1" | od -An -v -tu1 | LC_ALL=C awk '
    { for (i = 1; i <= NF; i++) bytes[++count] = $i }
    END {
      printf "\""
      for (i = 1; i <= count; i++) {
        b = bytes[i]
        if (b == 34 || b == 92) { printf "\\%c", b; continue }
        if (b == 8) { printf "\\b"; continue }
        if (b == 9) { printf "\\t"; continue }
        if (b == 10) { printf "\\n"; continue }
        if (b == 12) { printf "\\f"; continue }
        if (b == 13) { printf "\\r"; continue }
        if (b < 32 || b == 127) { printf "\\u%04x", b; continue }
        if (b < 128) { printf "%c", b; continue }
        width = b >= 194 && b <= 223 ? 2 : b >= 224 && b <= 239 ? 3 : b >= 240 && b <= 244 ? 4 : 0
        cp = b - (width == 2 ? 192 : width == 3 ? 224 : 240)
        valid = width > 0 && i + width - 1 <= count
        for (j = 1; valid && j < width; j++) {
          next_byte = bytes[i+j]
          if (next_byte < 128 || next_byte > 191) valid = 0
          cp = cp * 64 + next_byte - 128
        }
        if ((width == 3 && cp < 2048) || (width == 4 && cp < 65536) ||
            cp > 1114111 || (cp >= 55296 && cp <= 57343)) valid = 0
        if (!valid) { printf "\\u%04x", 56320 + b; continue }
        if (cp <= 65535) printf "\\u%04x", cp
        else {
          cp -= 65536
          printf "\\u%04x\\u%04x", 55296 + int(cp / 1024), 56320 + cp % 1024
        }
        i += width - 1
      }
      printf "\""
    }'
}
