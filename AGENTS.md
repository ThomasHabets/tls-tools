## General

* One logical change per commit
* Unit tests are at the bottom of the file, in `mod tests {`
* Never vendor dependencies
* Never skip presubmits
* Write tools like libraries, then binaries that use them
* Binaries can use anyhow. Library cannot.
* Ask before adding any dependency.
* For any new tool, add the same `after_help` no flag struct.

## Commit messages

* Max 72 characters per line, for both first line and body
* First line short description
* Further commit message elaborates on why with examples where possible
