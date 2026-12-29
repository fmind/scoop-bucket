#!/usr/bin/env bash
set -euo pipefail

# Strictly validate declarative Scoop manifests under bucket/.
root="${1:-.}"
bucket_dir="${root}/bucket"

if [[ ! -d ${bucket_dir} || -L ${bucket_dir} ]]; then
  echo "check-manifests: missing bucket directory under ${root}" >&2
  exit 1
fi

shopt -s nullglob dotglob
entries=("${bucket_dir}"/*)
shopt -u nullglob dotglob

if [[ ${#entries[@]} -ne 2 ]]; then
  echo "check-manifests: expected 2 manifest files in ${bucket_dir}, found ${#entries[@]}" >&2
  exit 1
fi

validate_manifest() {
  local file="$1"
  local file_name tool repo homepage
  file_name="$(basename -- "${file}")"

  if [[ ! -f ${file} || -L ${file} ]]; then
    echo "check-manifests: ${file} must be a regular non-symlink file" >&2
    exit 1
  fi

  case "${file_name}" in
  fmind.json)
    tool="fmind"
    repo="fmind/cli"
    homepage="https://www.fmind.dev/"
    ;;
  supagents.json)
    tool="supagents"
    repo="fmind/supagents"
    homepage="https://github.com/fmind/supagents"
    ;;
  *)
    echo "check-manifests: unexpected file ${file}" >&2
    exit 1
    ;;
  esac

  jq -e --arg tool "${tool}" --arg repo "${repo}" --arg homepage "${homepage}" '
    . as $root
    | (keys_unsorted | sort) == ["$schema", "architecture", "description", "homepage", "license", "version"]
    and (.["$schema"] == "https://raw.githubusercontent.com/ScoopInstaller/Scoop/master/schema.json")
    and (.version | type == "string" and test("\\A[0-9]+\\.[0-9]+\\.[0-9]+\\z"))
    and (.homepage == $homepage)
    and (.license == "MIT")
    and (.description | type == "string" and length > 0)
    and (.architecture | type == "object" and (keys_unsorted | sort) == ["64bit", "arm64"])
    and (.architecture["64bit"].hash != .architecture.arm64.hash)
    and ([
      {key: "64bit", arch: "amd64"},
      {key: "arm64", arch: "arm64"}
    ] | all(
      . as $a
      | $root.architecture[$a.key] as $entry
      | ($entry | type == "object" and (keys_unsorted | sort) == ["bin", "hash", "url"])
      and ($entry.bin == [$tool + ".exe"])
      and ($entry.hash | type == "string" and test("\\A[0-9a-f]{64}\\z"))
      and ($entry.url == ("https://github.com/" + $repo + "/releases/download/v" + $root.version + "/" + $tool + "_" + $root.version + "_windows_" + $a.arch + ".zip"))
    ))
  ' "${file}" >/dev/null
}

for entry in "${entries[@]}"; do
  validate_manifest "${entry}"
done
