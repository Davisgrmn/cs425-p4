#!/bin/bash
# Generate reports only from successful, current build and verification runs.
set -euo pipefail

DOCX=true
while getopts "mh" opt; do
    case "$opt" in
        m) DOCX=false ;;
        h) echo "Usage: $0 [-m] (Markdown only)"; exit 0 ;;
        *) exit 1 ;;
    esac
done
FINAL_REPORT=${FINAL_REPORT:-submission-report.md}
FINAL_REPORT_OUTPUT=${FINAL_REPORT_OUTPUT:-submission-report.docx}
export TZ=${TZ:-America/Denver}
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd -- "$SCRIPT_DIR/.."
LOG_DIR=$(mktemp -d)
trap 'rm -rf -- "$LOG_DIR"' EXIT

make clean
for target in all integration report leak leak-test; do
    echo "Running make $target ..."
    if ! make "$target" > "$LOG_DIR/$target.log" 2>&1; then
        cat "$LOG_DIR/$target.log" >&2
        exit 1
    fi
done

{
    printf '# Submission Report\n\n'
    printf -- '- Submission generated at %s\n\n' "$(date +'%Y-%m-%d %H:%M:%S %Z')"
    printf -- '- Machine info: %s\n\n' "$(uname -a)"
    printf '## Note to Students\n\nReview all sections before submitting.\n\n---\n\n'
    printf '## README\n\n'
    cat README.md
    for target in all integration report leak leak-test; do
        printf '\n---\n\n## make %s\n\n```text\n' "$target"
        sed 's/[[:blank:]]*$//' "$LOG_DIR/$target.log"
        printf '```\n'
    done
    for dir in src tests scripts; do
        printf '\n## %s Files\n\n' "$dir"
        for file in "$dir"/*; do
            [[ -f "$file" ]] || continue
            [[ "$file" == "$SCRIPT_DIR/create-submission-report.sh" ||
               "$file" == scripts/create-submission-report.sh ]] && continue
            case "$file" in
                *.c|*.h) language=c ;;
                *.sh) language=bash ;;
                *.py) language=python ;;
                *) continue ;;
            esac
            printf '### %s\n\n```%s\n' "$file" "$language"
            cat "$file"
            printf '\n```\n\n'
        done
    done
    printf '\n---\n\n## End of Report\n'
} > "$FINAL_REPORT"

if command -v sha256sum > /dev/null; then
    HASH=$(sha256sum "$FINAL_REPORT" | awk '{print $1}')
else
    HASH=$(shasum -a 256 "$FINAL_REPORT" | awk '{print $1}')
fi
printf '\nSHA-256 Hash of the report: %s\n\n' "$HASH" >> "$FINAL_REPORT"
printf 'Do not edit the generated report. Any changes will be reported as academic dishonesty\n' >> "$FINAL_REPORT"
if [[ "$DOCX" == true ]]; then
    pandoc -s "$FINAL_REPORT" -o "$FINAL_REPORT_OUTPUT"
    echo "Created $FINAL_REPORT_OUTPUT"
fi
echo "Created $FINAL_REPORT"
