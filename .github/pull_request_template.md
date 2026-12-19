<!-- A pull request's description opens with its text, not a heading. -->
<!-- markdownlint-disable-file MD041 -->
<!--
What this changes, and why. Link the issue it comes from: "Closes: #123" in the commit's footer.
CONTRIBUTING.md says how to build, test and write the commits.
-->

- [ ] Every commit follows Conventional Commits and is signed off (`git commit -s`).
- [ ] A change in behaviour comes with a scenario recorded from the Keycloak 26.5.3 image, or the test that failed
      before it.
- [ ] A difference from Keycloak that remains is a row in `docs/divergences.md`.
- [ ] A change to a README page updates its translations, or says which it leaves behind.
- [ ] `cargo test` passes (heavy suites run in GitHub Actions).
