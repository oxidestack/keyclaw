# The old suite's unpublished JARs as test fixtures: copied from an existing build of the
# upstream/keycloak submodule's pinned commit (upstream-tests/old-suite/target/build, made by the first
# `make upstream-old-tests`), with a .sha1 of the copied bytes. Run only when the submodule moves to another version.
OLD_SUITE_BUILD := upstream-tests/old-suite/target/build/testsuite/integration-arquillian

.PHONY: old-suite-fixtures

old-suite-fixtures:
	@test "$$(cat upstream-tests/old-suite/target/build/.built 2>/dev/null)" = "$$(git -C upstream/keycloak rev-parse HEAD)" \
		|| { echo "no old-suite build of the submodule's commit: run make upstream-old-tests first" >&2; exit 2; }
	cp $(OLD_SUITE_BUILD)/tests/base/target/integration-arquillian-tests-base-26.5.3-tests.jar \
		$(OLD_SUITE_BUILD)/tests/base/target/integration-arquillian-tests-base-26.5.3.jar tests/fixtures/class-server/
	cp $(OLD_SUITE_BUILD)/servers/auth-server/services/testsuite-providers/target/integration-arquillian-testsuite-providers-26.5.3.jar \
		$(OLD_SUITE_BUILD)/servers/auth-server/services/testsuite-providers-deployment/target/integration-arquillian-testsuite-providers-deployment-26.5.3.jar \
		tests/fixtures/providers/
	for jar in tests/fixtures/class-server/integration-arquillian-tests-base-26.5.3-tests.jar \
		tests/fixtures/class-server/integration-arquillian-tests-base-26.5.3.jar \
		tests/fixtures/providers/integration-arquillian-testsuite-providers-26.5.3.jar \
		tests/fixtures/providers/integration-arquillian-testsuite-providers-deployment-26.5.3.jar; do \
		shasum -a 1 "$$jar" | cut -d' ' -f1 | tr -d '\n' > "$$jar.sha1"; done
