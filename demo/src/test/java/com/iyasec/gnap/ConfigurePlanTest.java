// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.gnap;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

/**
 * The install script gives a test user attr1 on every run, as the Rust
 * library's, and its plan (what --dry-run prints) lists both calls: the
 * attribute defined with an admin:security token, then set on the user.
 */
class ConfigurePlanTest {
    @Test
    void thePlanSetsAttr1WheneverThereIsATestUser() throws Exception {
        String code = String.join("\n",
                "import sys",
                "sys.path.insert(0, 'scripts')",
                "import configure_iya_sts as mod",
                "files = mod.files_of('demo/gnap.json', 'http://127.0.0.1:3000')",
                "fields = mod.application_fields(files, '{}', True)",
                "assert fields['gnapSkipInteraction'] == 'TRUE', fields",
                "plan = mod.plan_for(files, 'https://sts.example', 'gnap-caep-risc-java-demo-user', '{}')",
                "attr = [c for c in plan if c['when'] == 'attribute']",
                "assert [c['path'] for c in attr] == ['https://sts.example/admin-api/policies/define-person-attribute',",
                "                                     'https://sts.example/admin-api/users/set-attribute'], attr",
                "assert 'admin:security' in attr[0]['why'], attr[0]",
                "assert attr[0]['body'] == {'name': 'attr1', 'label': 'Attribute 1', 'syntax': 'string', 'multiValued': False}",
                "assert attr[1]['body'] == {'user': 'gnap-caep-risc-java-demo-user', 'attribute': 'attr1', 'value': 'abc123'}",
                "assert plan.index(attr[0]) > max(i for i, c in enumerate(plan) if c['path'].endswith('/users/create'))",
                "assert not [c for c in mod.plan_for(files, 'https://sts.example', '', '{}') if c['when'] == 'attribute']",
                "assert '--pep' in mod.__doc__ and 'admin:security' in mod.__doc__",
                "import inspect",
                "main = inspect.getsource(mod.main)",
                "assert 'if args[\"pep\"]:\\n            set_test_attribute' not in main",
                "assert 'set_test_attribute(api, args[\"test_user\"])' in main",
                "print('ok')");
        assertEquals("ok", TrustChainTest.python("-c", code).strip());
    }
}
