# Third-Party Notice

The source in this crate is vendored from [`moli-robots`][origin] in the
[lexmount/moli][repo] repository (upstream commit at vendoring time: HEAD of
`main`, 2026-11-24).

Upstream license: MIT OR Apache-2.0 (dual-licensed, see the repository root).

Local adaptations:

* Crate and module renamed from `moli-robots` to `rever-robots`
* Test names translated to Korean per repository convention
* Test fixture agent tokens renamed from `MoliBot` to `ReverBot`
* Comment punctuation adjusted to repository style
* `RobotsPolicy` and `robots_txt_url`, which nothing here calls, left out

[origin]: https://github.com/lexmount/moli/tree/main/moli-robots
[repo]: https://github.com/lexmount/moli
