import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { releaseVersion } from './release.ts';

/**
 * Renders the Homebrew formula that builds a released tag from source on the
 * user's machine. It needs no Apple Silicon archive from GitHub. The tag and
 * its full commit are both pinned, so Homebrew rejects a moved tag.
 */
export function renderFormula(tag: string, commit: string): string {
  const version = releaseVersion(tag, tag.slice(1));
  if (!/^[a-f0-9]{40}$/.test(commit)) throw new Error('formula needs the full 40-character release commit');
  return `class Tapid < Formula
  desc "Deterministic JavaScript and TypeScript package manager"
  homepage "https://limetip.com/tapid/"
  url "https://github.com/LimeTip/tapid.git",
      tag:      "v${version}",
      revision: "${commit}"
  license "Apache-2.0"
  head "https://github.com/LimeTip/tapid.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/tapid-cli")
  end

  test do
    assert_match "tapid #{version}", shell_output("#{bin}/tapid --version")
  end
end
`;
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const [tag, commit, output] = process.argv.slice(2);
  if (!tag || !commit || !output || process.argv.length !== 5) throw new Error('usage: homebrew.ts TAG COMMIT OUTPUT_FILE');
  await writeFile(output, renderFormula(tag, commit));
}
