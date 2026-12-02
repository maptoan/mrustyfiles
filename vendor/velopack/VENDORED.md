# Velopack 1.2.161, vendored with two changes

This is the `velopack` crate 1.2.161 from crates.io (MIT, https://github.com/velopack/velopack), used through
`[patch.crates-io]` in the workspace's Cargo.toml.

The one change, in `src/download.rs` (`get_download_agent`): the HTTP agent verifies servers with ureq's platform verifier,
that is Windows' own certificate store and policy, instead of only the roots built into the program (webpki). Behind a proxy,
a filter or a company network that adds its own root certificate to Windows, the update check failed with "invalid peer
certificate: UnknownIssuer" (rustyfiles issue 121). `Cargo.toml` turns on ureq's `platform-verifier` feature for it.

To move to a newer Velopack: copy the new crate here and make the same changes again (or drop this folder and the patch line
if Velopack lets the TLS roots be chosen by then).

The second change, in `src/manager.rs` (`download_and_apply_delta_updates`): each delta package's download progress is
passed on into the overall progress (0-70 %) instead of `None`. A single delta showed 0 % until it had arrived, minutes on a slow
line (a Discord report: "stuck at 0% for ~10 minutes, then suddenly ready").

The third change, in `src/manager.rs` (`verify_package_checksum`, `download_updates`, `download_and_apply_delta_updates`): SHA-1 fallback is removed (`asset.SHA256` is required); an existing package on disk is verified with `verify_package_checksum` before returning `Ok` (deleted and re-downloaded once if corrupt); and the full package reconstructed from delta patches is verified with `verify_package_checksum` before renaming or extracting `Squirrel.exe`.

The fourth change, in `src/manager.rs` (`set_package_verifier`, `run_package_verifier`, `download_updates`): adds a one-time static package verification hook invoked after `verify_package_checksum` succeeds and before renaming `.partial` to `.nupkg` or extracting `Squirrel.exe`. If the hook returns an error, both `.partial` and `.nupkg` are removed.

The fifth change, in `src/download.rs` and `src/sources/*`: sets a default 60-second global HTTP timeout when `HttpOptions.TimeoutMilliseconds` is unset or 0, and enforces a download byte ceiling of `asset.Size + 1 MiB` (`download_url_to_file_capped` / `download_byte_cap`) across HTTP, GitHub, GitLab, Gitea, and Flow sources.
Cargo.lock tại thư mục này chỉ phục vụ bước test độc lập trong CI fork (bản dựng workspace vẫn theo Cargo.lock gốc), sinh bằng cargo generate-lockfile.
