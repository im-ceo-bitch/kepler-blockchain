# iPhone-only GitHub import

You can create and populate a new GitHub repository without a Mac or a computer.

1. On GitHub in Safari, create a **private** repository `spider-chain` with an initial README file to establish the `main` branch.
2. In that new repository use **Add file > Create new file**. Name the file exactly `.github/workflows/bootstrap.yml`.
3. Copy the content of the separately supplied `spider-chain-bootstrap.yml` into that workflow file and commit it to `main`.
4. Use **Add file > Upload files** in the new repository to upload **the intact** `spider-chain-v01.zip` in the root. Commit this archive to `main`.
5. GitHub Actions should run **Import Spider Chain initial ZIP**. It extracts project files, deletes both the uploaded ZIP and the temporary bootstrap workflow, and commits the source tree.
6. GitHub Actions then runs **Spider Chain — Rust checks** on the imported source. Check logs for Cargo compilation, tests and the demo. If the bootstrap has insufficient permissions, repository settings may need to enable GitHub Actions write permissions for the workflow token.

**Important:** GitHub does not extract uploaded ZIP files by itself; this bootstrap workflow is required for the above method. The automation has permission to write to the repository, so use it only in your own private repo and allow it to delete itself after the import. The import flow has not been run against a real GitHub account here.

There is no live mainnet or real USDT in the uploaded source.
