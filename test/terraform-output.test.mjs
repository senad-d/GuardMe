import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import { withCallFacts } from "../src/events/call-facts.ts";
import { evaluateGuardedToolCall } from "../src/events/register-guard.ts";
import { startGuardMeSession, stopGuardMeSession } from "../src/events/register-lifecycle.ts";
import { hideShownValues, registerRedaction } from "../src/events/register-redaction.ts";
import { markShownOutput, takeShownOutput } from "../src/events/shown-outputs.ts";
import { shownOutputSource } from "../src/policy/terraform-output.ts";
import { hiddenMarker } from "../src/policy/secret-values.ts";
import { outsideRoot } from "./support/outside-root.mjs";

const FOLDER = "/synthetic/missing";
const mark = (name, source = "terraform-plan") => hiddenMarker(name, source);
async function shown(text, { source = "terraform-plan", environment = {} } = {}) {
  const result = await hideShownValues({ content: [{ type: "text", text }] }, { projectFolder: FOLDER, environment, shownOutput: { source, bare: [] } });
  return result?.content[0].text ?? text;
}
const lines = (...parts) => parts.join("\n");

test("tool-result redaction combines named and bare outputs without changing non-text content", async () => {
  const bareValue = "synthetic-Bare-Pw-001";
  const namedValue = "synthetic named password 002";
  const image = { type: "image", mimeType: "image/png", data: "c3ludGhldGlj" };
  const result = await hideShownValues({
    content: [{ type: "text", text: bareValue }, image, { type: "text", text: `password = "${namedValue}"` }],
    details: { bareValue, namedValue },
  }, {
    projectFolder: FOLDER,
    environment: {},
    shownOutput: { source: "terraform-output", bare: [{ names: ["output_password"], folders: [], namesUnknown: false, alone: true }] },
  });
  const bareMark = mark("output_password", "terraform-output");
  const namedMark = mark("password", "terraform-output");
  assert.deepEqual(result?.content, [{ type: "text", text: bareMark }, image, { type: "text", text: `password = "${namedMark}"` }]);
  assert.deepEqual(result?.details, { bareValue: bareMark, namedValue: namedMark });
});

// Terraform 1.14.5 printed these forms for a `terraform_data` resource with synthetic values.
const CHANGE = lines(
  '  # terraform_data.a will be updated in-place',
  '  ~ resource "terraform_data" "a" {',
  '        id     = "fbe1793d-7812-806d-dbae-4dc02695efb2"',
  '      ~ input  = {',
  '          ~ environment    = [',
  '              ~ {',
  '                    name  = "DB_PASSWORD"',
  '                  ~ value = "synthetic-env-Pw-0011" -> "synthetic-env-Pw-0012"',
  '                },',
  '                {',
  '                    name  = "MODE"',
  '                    value = "synthetic-mode-value-0013"',
  '                },',
  '            ]',
  '          ~ multi_password = <<-EOT',
  '                line-one-Synthetic-0014',
  '                short',
  '              - line-three-Synthetic-0015',
  '              + line-three-Synthetic-0016',
  '            EOT',
  '          ~ password       = "synthetic-Old-Password-0001" -> "synthetic-New-Password-0099" # forces replacement',
  '          ~ access_tokens  = [',
  '                # (1 unchanged element hidden)',
  '                "synthetic-list-Pw-0010",',
  '              ~ "synthetic-list-Pw-0017" -> "synthetic-list-Pw-0018",',
  '            ]',
  '          ~ secret_string  = jsonencode(',
  '              ~ {',
  '                  ~ password = "synthetic-inner-Pw-0004" -> "synthetic-inner-Pw-0005"',
  '                    # (2 unchanged attributes hidden)',
  '                }',
  '            )',
  '          ~ type_password  = "synthetic-typed-Pw-0019" -> [',
  '              + "synthetic-typed-Pw-0020",',
  '            ]',
  '          ~ json_secret    = jsonencode(',
  '                {',
  '                  - password = "synthetic-json-Pw-0021"',
  '                }',
  '            ) -> "synthetic-nojson-Pw-0022"',
  '          ~ null_password  = null -> <<-EOT',
  '                first-Synthetic-0023',
  '            EOT',
  '            # (10 unchanged attributes hidden)',
  '        }',
  '    }',
  '',
  'Changes to Outputs:',
  '  ~ db_password = "synthetic-Old-Password-0001" -> "synthetic-New-Password-0099"',
  '  - plain       = "https://example.test" -> null',
);

test("terraform output O1: both sides of a change, a list, a heredoc, jsonencode and a name with its value are hidden", async () => {
  assert.equal(await shown(CHANGE), lines(
    '  # terraform_data.a will be updated in-place',
    '  ~ resource "terraform_data" "a" {',
    '        id     = "fbe1793d-7812-806d-dbae-4dc02695efb2"',
    '      ~ input  = {',
    '          ~ environment    = [',
    '              ~ {',
    '                    name  = "DB_PASSWORD"',
    `                  ~ value = "${mark("DB_PASSWORD")}" -> "${mark("DB_PASSWORD")}"`,
    '                },',
    '                {',
    '                    name  = "MODE"',
    '                    value = "synthetic-mode-value-0013"',
    '                },',
    '            ]',
    '          ~ multi_password = <<-EOT',
    `                ${mark("multi_password")}`,
    '            EOT',
    `          ~ password       = "${mark("password")}" -> "${mark("password")}" # forces replacement`,
    '          ~ access_tokens  = [',
    '                # (1 unchanged element hidden)',
    `                "${mark("access_tokens")}",`,
    `              ~ "${mark("access_tokens")}" -> "${mark("access_tokens")}",`,
    '            ]',
    '          ~ secret_string  = jsonencode(',
    '              ~ {',
    `                  ~ password = "${mark("password")}" -> "${mark("password")}"`,
    '                    # (2 unchanged attributes hidden)',
    '                }',
    '            )',
    `          ~ type_password  = "${mark("type_password")}" -> [`,
    `              + "${mark("type_password")}",`,
    '            ]',
    '          ~ json_secret    = jsonencode(',
    '                {',
    `                  - password = "${mark("password")}"`,
    '                }',
    `            ) -> "${mark("json_secret")}"`,
    '          ~ null_password  = null -> <<-EOT',
    `                ${mark("null_password")}`,
    '            EOT',
    '            # (10 unchanged attributes hidden)',
    '        }',
    '    }',
    '',
    'Changes to Outputs:',
    `  ~ db_password = "${mark("password")}" -> "${mark("password")}"`,
    '  - plain       = "https://example.test" -> null',
  ));
});

test("terraform output O2: the colour codes that Terraform prints into a pipe do not keep a value visible", async () => {
  const green = "\u001b[32m+\u001b[0m\u001b[0m";
  const yellow = "\u001b[33m~\u001b[0m\u001b[0m";
  const text = lines(
    `      ${green} password = "synthetic-color-Pw-0101"`,
    `          ${yellow} api_token = "synthetic-color-Tok-0102" \u001b[33m->\u001b[0m\u001b[0m "synthetic-color-Tok-0103"`,
    `          ${yellow} multi_password = <<-EOT`,
    '                short',
    '                \u001b[31m-\u001b[0m\u001b[0m old-Pw-0104',
    '                \u001b[32m+\u001b[0m\u001b[0m new-Pw-0105',
    '            EOT',
    `      ${green} engine = "postgres-plain-0106"`,
  );
  assert.equal(await shown(text), lines(
    `      ${green} password = "${mark("password")}"`,
    `          ${yellow} api_token = "${mark("api_token")}" \u001b[33m->\u001b[0m\u001b[0m "${mark("api_token")}"`,
    `          ${yellow} multi_password = <<-EOT`,
    `                ${mark("multi_password")}`,
    '            EOT',
    `      ${green} engine = "postgres-plain-0106"`,
  ));
});

test("terraform output O3: a pipe that keeps some lines leaves no value, and an unfinished heredoc hides no line behind it", async () => {
  assert.equal(await shown(lines('12:      + password = "synthetic-grep-Pw-0201"', '40:      + private_key = <<-EOT', '61:      + kms_key_id = "alias/synthetic-0202"')),
    lines(`12:      + password = "${mark("password")}"`, '40:      + private_key = <<-EOT', '61:      + kms_key_id = "alias/synthetic-0202"'));
  assert.equal(await shown('      + password = "synthetic-cut-Pw-02'), `      + password = "${mark("password")}`);
  assert.equal(await shown(lines("            export DB_PASSWORD=synthetic-grep-Pw-0203", "            password: synthetic-grep-Pw-0204", 'rootPassword: "synthetic-grep-Pw-0205"')),
    lines(`            export DB_PASSWORD=${mark("DB_PASSWORD")}`, `            password: ${mark("password")}`, `rootPassword: "${mark("rootPassword")}"`));
  const numbered = lines('40:      + multi_password = <<-EOT', '41-            short', '42-            tail-0207', '43-        EOT', '60:      + tokens = [', '61-          + "synthetic-grep-Tok-0208",');
  assert.equal(await shown(numbered), lines('40:      + multi_password = <<-EOT', `41-            ${mark("multi_password")}`, '43-        EOT', '60:      + tokens = [', `61-          + "${mark("tokens")}",`));
  assert.equal(await shown(numbered.replace(/^(\d+)[:-]/gmu, "    $1\t")), lines('    40\t      + multi_password = <<-EOT', `    41\t            ${mark("multi_password")}`, '    43\t        EOT', '    60\t      + tokens = [', `    61\t          + "${mark("tokens")}",`));
  const unfinished = lines("          + deep_password = <<-EOT", "                short", "                tail-0209", "          + tags = {", '              + "Name" = "synthetic-0210"', "            }", "      + note = <<-EOT", "            synthetic-0211", "        EOT");
  assert.equal(await shown(unfinished), unfinished.replace(/short\n\s+tail-0209/u, mark("deep_password")));
  const key = Buffer.from("synthetic-private-key-line-0206").toString("base64");
  const cut = await shown(lines("      + content = <<-EOT", "            -----BEGIN PRIVATE KEY-----", `            ${key}`, "            c2hvcnQ="));
  assert.equal(cut, lines("      + content = <<-EOT", `            ${mark("private-key")}`));
  const whole = await shown(lines("      + content = <<-EOT", "            # key", "            -----BEGIN RSA PRIVATE KEY-----", "            Proc-Type: 4,ENCRYPTED", "", `            ${key}`, "            -----END RSA PRIVATE KEY-----", "            # end of the synthetic key", "        EOT"));
  assert.equal(whole, lines("      + content = <<-EOT", "            # key", `            ${mark("private-key")}`, "            # end of the synthetic key", "        EOT"));
});

test("terraform output O4: assignments, YAML and lists of name and value inside a heredoc are read", async () => {
  const text = lines(
    '      + values    = [',
    '          + <<-EOT',
    '                "auth":',
    '                  "existingSecret": "db-credentials"',
    '                  "rootPassword": "synthetic-yaml-Pw-0301"',
    '                  replicationPassword: \'synthetic-yaml-Pw-0302\'',
    '                env:',
    '                - "name": "DB_PASSWORD"',
    '                  "value": "synthetic-yaml-Pw-0303"',
    '                - name: API_TOKEN',
    '                  value: synthetic-yaml-Tok-0304',
    '                - name: MODE',
    '                  value: synthetic-yaml-mode-0305',
    '            EOT,',
    '        ]',
    '      + user_data = <<-EOT',
    '            #!/bin/sh',
    '            export DB_PASSWORD=synthetic-user-Pw-0306; run',
    '            TOKEN=$(curl -X PUT "http://169.254.169.254/latest/api/token")',
    '            PASSWORD="${db_password}"',
    '            PASSWORD="$(aws ssm get-parameter --name "/synthetic/0308" --query "Parameter.Value")"',
    '            rootPassword: "{{ .Values.auth.password }}"',
    '            region=eu-central-1-synthetic-0307',
    '        EOT',
  );
  const result = await shown(text);
  assert.doesNotMatch(result, /0301|0302|0303|0304|0306/u);
  for (const kept of ["db-credentials", "synthetic-yaml-mode-0305", 'TOKEN=$(curl -X PUT "http://169.254.169.254/latest/api/token")', 'PASSWORD="${db_password}"', 'PASSWORD="$(aws ssm get-parameter --name "/synthetic/0308" --query "Parameter.Value")"', 'rootPassword: "{{ .Values.auth.password }}"', "eu-central-1-synthetic-0307"]) assert.ok(result.includes(kept), kept);
});

test("terraform output O13: a value belongs to a name in the same block only, and a line that repeats the end word does not end a heredoc", async () => {
  const other = lines("      + env {", '          + name = "DB_PASSWORD"', "          + value_from {", "            }", "        }", "      + toleration {", '          + value = "synthetic-0351"', "        }", "      - name: DB_PASSWORD", "        valueFrom:", "          value: synthetic-0352");
  assert.equal(await shown(other), other);
  const repeated = lines("      + eot_password = <<-EOT", "            first", "            EOT", "            last-0353", "        EOT", '      + engine = "synthetic-0354"');
  assert.equal(await shown(repeated), lines("      + eot_password = <<-EOT", `            ${mark("eot_password")}`, "        EOT", '      + engine = "synthetic-0354"'));
  assert.equal(await shown(lines("db_password = <<EOT", "EOTher", "last-0355", "EOT")), lines("db_password = <<EOT", mark("db_password"), "EOT"));
});

test("terraform output O5: JSON output is read by name, by its marks and as JSON lines", async () => {
  const change = { before: { password: "synthetic-json-Pw-0401", note: "synthetic-json-marked-0402 & more", region: "synthetic-region-0403" }, before_sensitive: { note: true },
    after: { password: "synthetic-json-Pw-0404&<x>", access_tokens: ["synthetic-json-Pw-0405"], secret_string: JSON.stringify({ password: "synthetic-json-Pw-0406" }) }, after_sensitive: {} };
  const doc = { variables: { db_password: { value: "synthetic-json-Pw-0407" }, region: { value: "synthetic-region-0408" } }, resource_changes: [{ address: "a.b", change }],
    planned_values: { outputs: { endpoint: { sensitive: true, value: "synthetic-json-Marked-0409" }, plain: { sensitive: false, value: "synthetic-plain-0410" } },
      root_module: { resources: [{ values: { settings: [{ inner: "synthetic-json-Marked-0411" }] }, sensitive_values: { settings: [{ inner: true }] } }] } } };
  // Go writes these three characters as escapes into JSON.
  const go = (value, space) => JSON.stringify(value, null, space).replace(/[<>&]/gu, (char) => `\\u00${char.charCodeAt(0).toString(16)}`);
  for (const text of [go(doc), go(doc, 2), lines('{"@level":"info","type":"version"}', go(doc))]) {
    const result = await shown(text, { source: "terraform-show" });
    assert.doesNotMatch(result, /040[124567]|0409|0411/u);
    for (const kept of ["synthetic-region-0403", "synthetic-region-0408", "synthetic-plain-0410"]) assert.ok(result.includes(kept), kept);
  }
  assert.equal(await shown('  "api_token":"synthetic-cut-Tok-0412","region":"synthetic-0413","x":{"name":"DB_PASSWORD","value":"synthetic-cut-Pw-0414"'),
    `  "api_token":"${mark("api_token")}","region":"synthetic-0413","x":{"name":"DB_PASSWORD","value":"${mark("DB_PASSWORD")}"`);
});

test("terraform output O6: the log lines of Terragrunt and the output form of a map are read", async () => {
  const log = (text) => `10:09:19.809 STDOUT [prod/vpc] tofu: ${text}`;
  assert.equal(await shown(lines(log('      + password = "synthetic-tg-Pw-0501"'), log("      + multi_password = <<-EOT"), log("            short"), log("            tail-Pw-0502"), log("        EOT"), log('      + engine = "synthetic-0503"')), { source: "terragrunt-plan" }),
    lines(log(`      + password = "${mark("password", "terragrunt-plan")}"`), log("      + multi_password = <<-EOT"), log(`            ${mark("multi_password", "terragrunt-plan")}`), log("        EOT"), log('      + engine = "synthetic-0503"')));
  const json = (msg) => JSON.stringify({ time: "2026-12-26T10:09:19Z", level: "stdout", prefix: "prod/vpc", "tf-path": "tofu", msg });
  assert.equal(await shown(lines(json('      + password = "synthetic-tg-Pw-0509"'), json('      + engine = "synthetic-0510"')), { source: "terragrunt-plan" }), lines(json(`      + password = "${mark("password", "terragrunt-plan")}"`), json('      + engine = "synthetic-0510"')));
  assert.equal(await shown('time=2026-12-26T10:09:19Z level=stdout prefix=prod/vpc tf-path=tofu msg=      + password = "synthetic-tg-Pw-0511"'), `time=2026-12-26T10:09:19Z level=stdout prefix=prod/vpc tf-path=tofu msg=      + password = "${mark("password")}"`);
  const output = lines("db = {", '  "hosts" = [', '    "synthetic-host-0504",', "  ]", '  "password" = "synthetic-out-Pw-0505"', '  "we\\"ird-password" = "synthetic-\\"quoted\\"-Pw-0506"', "}", "db_password = <<EOT", "line-one", "line-Pw-0507", "EOT", 'plain = "synthetic-0508"');
  assert.equal(await shown(output), lines("db = {", '  "hosts" = [', '    "synthetic-host-0504",', "  ]", `  "password" = "${mark("password")}"`, `  "we\\"ird-password" = "${mark('we"ird-password')}"`, "}", "db_password = <<EOT", mark("db_password"), "EOT", 'plain = "synthetic-0508"'));
});

test("terraform output O7: a hidden value is hidden at each place of the result, and an address with a password too", async () => {
  const text = lines('      + password = "synthetic-again-Pw-0601"', '      + command  = "psql --password=synthetic-again-Pw-0601"', '      + url      = "https://robot:synthetic-url-Pw-0602@git.example.test/x"', '      + repo     = "https://git.example.test/synthetic-0603"');
  assert.equal(await shown(text), lines(`      + password = "${mark("password")}"`, `      + command  = "psql --password=${mark("password")}"`, `      + url      = "${mark("password")}"`, '      + repo     = "https://git.example.test/synthetic-0603"'));
  assert.match(await shown('      + setting = "synthetic-declared-0604"', { environment: { GUARDME_SECRET_VARIABLES: "setting" } }), /\[hidden by GuardMe: setting in terraform-plan\]/u);
});

const ORDINARY = lines(
  "random_password.db: Creating...",
  "random_password.db: Creation complete after 0s [id=none]",
  "aws_secretsmanager_secret.db_password: Refreshing state... [id=arn:aws:secretsmanager:eu-central-1:000000000000:secret:prod/db-AbCdEf]",
  '  # module.auth_token.aws_ssm_parameter.api_token["prod"] will be created',
  '  + resource "aws_db_instance" "db" {',
  '      + arn                                   = (known after apply)',
  '      + identifier                            = "orders-production-0701"',
  '      + iam_database_authentication_enabled   = true',
  '      + kms_key_id                            = "arn:aws:kms:eu-central-1:000000000000:key/0b55b85d-b145-f392-7fc3-d6ad9ca3268c"',
  '      + manage_master_user_password           = true',
  '      + master_user_secret_kms_key_id         = "0b55b85d-b145-f392-7fc3-d6ad9ca3268c"',
  '      + master_username                       = "orders_admin_0702"',
  '      + password                              = (sensitive value)',
  '      + password_wo                           = (write-only attribute)',
  '      + password_wo_version                   = 20240101',
  '      + performance_insights_kms_key_id       = "arn:aws:kms:eu-central-1:000000000000:alias/rds"',
  '      + db_parameter_group_name               = "orders-postgres16"',
  '      + parameter {',
  '          + name         = "password_encryption"',
  '          + value        = "scram-sha-256"',
  "        }",
  "    }",
  '  + resource "aws_db_proxy" "db" {',
  "      + auth {",
  '          + auth_scheme               = "SECRETS"',
  '          + client_password_auth_type = "POSTGRES_SCRAM_SHA_256"',
  '          + iam_auth                  = "REQUIRED"',
  '          + secret_arn                = "arn:aws:secretsmanager:eu-central-1:000000000000:secret:prod/db-AbCdEf"',
  "        }",
  "    }",
  '  + resource "aws_instance" "web" {',
  '      ~ ami                                  = "ami-0a1b2c3d4e5f67890" -> "ami-0fedcba9876543210" # forces replacement',
  "      + get_password_data                    = false",
  '      + key_name                             = "deploy-key-2024-Main"',
  '      + password_data                        = ""',
  '      + private_dns                          = "ip-10-0-12-34.eu-central-1.compute.internal"',
  '      + private_ip                           = "10.0.12.34"',
  '      + secondary_private_ips                = [',
  '          + "10.0.112.35",',
  "        ]",
  "      + metadata_options {",
  '          + http_tokens   = "required"',
  '          + http_endpoint = "enabled"',
  "        }",
  '      + tags                                 = {',
  '          + "Name"          = "orders-web-0703"',
  '          + "SecretOwner"   = "platform-team"',
  '          + "aws:cloudformation:stack-name" = "OrdersWebStack0704"',
  "        }",
  "    }",
  '  + resource "aws_vpc_endpoint" "s3" {',
  "      + private_dns_enabled = true",
  '      + private_dns_only_for_inbound_resolver_endpoint = "resolver-endpoint"',
  "      + policy = jsonencode(",
  "            {",
  "              + Statement = [",
  "                  + {",
  '                      + Action    = "secretsmanager:GetSecretValue"',
  "                      + Condition = {",
  "                          + StringEquals = {",
  '                              + "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"',
  '                              + "token.actions.githubusercontent.com:sub" = "repo:Synthetic/Project0705:ref:refs/heads/main"',
  "                            }",
  "                        }",
  '                      + Resource  = "arn:aws:secretsmanager:eu-central-1:000000000000:secret:prod/*"',
  "                    },",
  "                ]",
  '              + Version   = "2012-10-17"',
  "            }",
  "        )",
  "    }",
  '  + resource "aws_dynamodb_table" "t" {',
  '      + hash_key  = "CustomerId0706"',
  '      + range_key = "created_at_utc"',
  "    }",
  '  + resource "aws_lambda_function" "f" {',
  '      + s3_key           = "releases/orders-1.2.3/Lambda0707.zip"',
  '      + source_code_hash = "3q2+7wAAsyntheticHASH0708AAAABBBBCCCCDDDDEEE="',
  "      + environment {",
  "          + variables = {",
  '              + "DB_SECRET_ARN"    = "arn:aws:secretsmanager:eu-central-1:000000000000:secret:prod/db-AbCdEf"',
  '              + "JWT_ISSUER"       = "https://auth.example.test/realms/orders"',
  '              + "KMS_KEY"          = "alias/Orders-Prod-2024"',
  '              + "LOG_LEVEL"        = "information-0709"',
  '              + "SECRET_NAME"      = "prod/Orders/Db0710"',
  '              + "TOKEN_TTL"        = "86400000000"',
  "            }",
  "        }",
  "    }",
  '  + resource "aws_ecs_task_definition" "t" {',
  "      + container_definitions = jsonencode(",
  "            [",
  "              + {",
  "                  + secrets = [",
  "                      + {",
  '                          + name      = "DB_PASSWORD"',
  '                          + valueFrom = "arn:aws:ssm:eu-central-1:000000000000:parameter/Orders/Db0711"',
  "                        },",
  "                    ]",
  "                },",
  "            ]",
  "        )",
  "    }",
  '  + resource "aws_cognito_user_pool_client" "c" {',
  "      + explicit_auth_flows = [",
  '          + "ALLOW_REFRESH_TOKEN_AUTH",',
  '          + "ALLOW_USER_SRP_AUTH",',
  "        ]",
  "      + generate_secret     = false",
  "      + token_validity_units {",
  '          + access_token  = "minutes"',
  "        }",
  "    }",
  '  + resource "aws_key_pair" "k" {',
  '      + fingerprint = "SHA256:SyntheticFingerprint0712AbCdEf"',
  '      + public_key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthetic0713 deploy"',
  "    }",
  '  + resource "aws_secretsmanager_secret_version" "v" {',
  '      + secret_id     = "Prod/Orders/Db0714"',
  "      + secret_string = (sensitive value)",
  '      + version_id    = "0B55B85D-b145-f392-7fc3-d6ad9ca3268c"',
  "    }",
  '  + resource "azurerm_linux_virtual_machine" "vm" {',
  "      + disable_password_authentication = true",
  '      + private_ip_address              = "10.20.130.44"',
  '      + key_vault_id                    = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/RG0715/providers/Microsoft.KeyVault/vaults/Kv0715"',
  "    }",
  '  + resource "azurerm_private_endpoint" "pe" {',
  "      + private_dns_zone_group {",
  "          + private_dns_zone_ids = [",
  '              + "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/RG0716/providers/Microsoft.Network/privateDnsZones/privatelink.blob.core.windows.net",',
  "            ]",
  "        }",
  "    }",
  '  + resource "azurerm_kubernetes_cluster" "aks" {',
  '      + private_fqdn = "aks-app-1a2b3c.privatelink.westeurope.azmk8s.io"',
  "      + key_vault_secrets_provider {",
  '          + secret_rotation_interval = "8760h0m0s"',
  "        }",
  "    }",
  '  + resource "azurerm_storage_account" "s" {',
  "      + primary_access_key        = (sensitive value)",
  "      + shared_access_key_enabled = true",
  "    }",
  '  + resource "google_sql_database_instance" "db" {',
  '      + private_network = "projects/acme-prod-123456/global/networks/Main0717"',
  "    }",
  '  + resource "google_compute_subnetwork" "s" {',
  '      + private_ipv6_google_access = "DISABLE_GOOGLE_ACCESS"',
  "    }",
  '  + resource "google_cloud_run_v2_service" "r" {',
  "      + env {",
  '          + name = "DB_PASSWORD"',
  "          + value_source {",
  "              + secret_key_ref {",
  '                  + secret  = "orders-db-password"',
  '                  + version = "latest"',
  "                }",
  "            }",
  "        }",
  "    }",
  '  + resource "google_secret_manager_secret_version" "v" {',
  '      + secret      = "projects/acme-prod-123456/secrets/orders-db-password"',
  "      + secret_data = (sensitive value)",
  "    }",
  '  + resource "kubernetes_deployment" "d" {',
  "      + automount_service_account_token = true",
  "      + image_pull_secrets {",
  '          + name = "registry-Credentials-0718"',
  "        }",
  "      + env {",
  '          + name = "DB_PASSWORD"',
  "          + value_from {",
  "              + secret_key_ref {",
  '                  + key  = "Password-Key-0719"',
  '                  + name = "Orders-Secret-0720"',
  "                }",
  "            }",
  "        }",
  "    }",
  '  + resource "kubernetes_ingress_v1" "i" {',
  "      + annotations = {",
  '          + "nginx.ingress.kubernetes.io/auth-realm"      = "Authentication Required"',
  '          + "nginx.ingress.kubernetes.io/auth-secret"     = "basic-auth"',
  '          + "nginx.ingress.kubernetes.io/auth-tls-secret" = "default/ca-secret"',
  "        }",
  "    }",
  '  + resource "vault_approle_auth_backend_role" "r" {',
  "      + secret_id_bound_cidrs = [",
  '          + "10.0.0.0/16",',
  "        ]",
  "      + secret_id_ttl         = 86400000",
  "      + token_policies        = [",
  '          + "app-read-only",',
  "        ]",
  "    }",
  '      + backend_config = { key = "Prod/orders/terraform0721.tfstate" }',
  "      ~ token_ttl       = 10000000 -> 20000000",
  "      ~ password_length = 12345678 -> 23456789",
  "Plan: 9 to add, 1 to change, 0 to destroy.",
  "Warning: Argument is deprecated",
);

test("terraform output O8: a plan with the ordinary attributes of AWS, Azure, Google and Kubernetes stays as it is", async () => {
  const result = (await shown(ORDINARY)).split("\n");
  for (const [index, line] of ORDINARY.split("\n").entries()) assert.equal(result[index], line);
  assert.ok(ORDINARY.split("\n").filter((line) => /\S\s+= \S/u.test(line)).length >= 40);
});

test("terraform output O9: only the secrets go from a plan that mixes them with ordinary attributes", async () => {
  const secrets = {
    password: "synthetic-Pw-0801", master_password: "synthetic lower case words", admin_password: "synthetic-lower-words", root_password: "Synthetic!0803", auth_token: "synthetic0804AuthToken",
    client_secret: "S~synthetic0805.Value", secret_key: "synthetic0806/Secret+Key", primary_access_key: "Synthetic0807AccessKey+/==", primary_connection_string: "AccountName=x;AccountKey=Synthetic0808==",
    database_url: "postgres://app:synthetic-0809@db.example.test/app", bearer_token: "abcdef.0123456789abcdef", api_token: "z9y8x7w6v5u4", private_key: "Synthetic0810WireGuardPrivateKeyAAAAAAAAAAA=", github_token: "ghp_Synthetic0811AAAABBBBCCCC",
    api_key: "synthetic-0812-lower", pass: "synthetic-0813",
  };
  const text = Object.entries(secrets).map(([name, value]) => `      + ${name} = ${JSON.stringify(value)}`).join("\n");
  assert.equal(await shown(`${ORDINARY}\n${text}`), `${ORDINARY}\n${Object.keys(secrets).map((name) => `      + ${name} = "${mark(name)}"`).join("\n")}`);
});

test("terraform output O10: the call that shows a plan or a state is found in each place, and other calls are not", () => {
  const found = {
    "terraform plan": "terraform-plan", "terraform -chdir=infra plan -no-color": "terraform-plan", "cd infra && terraform show | grep -i pass": "terraform-show", "terraform show p.out": "terraform-show",
    "terraform -chdir=infra state show 'aws_db_instance.a[0]'": "terraform-state-show", "tofu plan": "tofu-plan", "terragrunt plan": "terragrunt-plan", "terragrunt run -- show": "terragrunt-show",
    "terragrunt run --all plan": "terragrunt-plan", "terragrunt run --all --filter 'prod/**' -- plan": "terragrunt-plan", "terragrunt run-all plan": "terragrunt-plan", "terragrunt state show a.b": "terragrunt-state-show",
    "timeout 60 terraform plan": "terraform-plan", "env TF_LOG=ERROR terraform plan": "terraform-plan", "bash -c 'terraform plan'": "terraform-plan", "/usr/local/bin/terraform plan 2>&1 | tail -50": "terraform-plan",
    "for r in $(terraform state list); do terraform state show \"$r\"; done": "terraform-state-show", "x=$(terraform show); echo \"$x\"": "terraform-show", "docker run --rm hashicorp/terraform plan": "terraform-plan",
    "terraform state list | xargs -n1 terraform state show": "terraform-state-show", "terraform apply p.out": "terraform-apply", "terraform output": "terraform-output", "echo 'local.x' | terraform console": "terraform-console",
    "ter''raform plan": "terraform-plan", "terraform init && terraform plan": "terraform-plan",
  };
  for (const [command, source] of Object.entries(found)) assert.equal(shownOutputSource(command), source, command);
  for (const command of ["terraform init", "terraform validate", "terraform fmt -diff", "terraform state list", "terraform workspace show", "terraform version", "cat plan.txt", "git show", "grep -rn terraform docs", "rm -rf .terraform", "terragrunt hcl fmt"]) {
    assert.equal(shownOutputSource(command), undefined, command);
  }
});

test("terraform output O11: the result of a call that runs terraform is hidden once, also when a script starts it, and other results are not", async () => {
  const root = outsideRoot("guardme-terraform-output-");
  const cwd = join(root, "project");
  await mkdir(cwd, { recursive: true });
  await mkdir(join(root, "home"), { recursive: true });
  await writeFile(join(cwd, "plan.sh"), "#!/bin/sh\nterraform plan -no-color\n", { mode: 0o755 });
  const handlers = {};
  registerRedaction({ on: (name, handler) => { handlers[name] = handler; } });
  const ctx = { cwd, hasUI: false, mode: "print", isProjectTrusted: () => true, ui: { setStatus() {}, notify() {} } };
  await startGuardMeSession(ctx, { homeDir: join(root, "home"), environment: {} });
  const text = '      + password = "synthetic-call-Pw-0901"';
  const resultOf = async (command) => {
    const refused = await evaluateGuardedToolCall({ toolName: "bash", toolCallId: command, input: { command } }, ctx);
    const again = async () => (await handlers.tool_result({ toolCallId: command, content: [{ type: "text", text }] }, { cwd }))?.content[0].text;
    return [refused?.block === true, await again(), await again()];
  };
  try {
    for (const command of ["terraform plan", "cd infra && terraform show | grep password", "terragrunt run --all plan", "./plan.sh"]) {
      const [refused, first, second] = await resultOf(command);
      assert.deepEqual([refused, second], [false, undefined], command);
      assert.match(first ?? "", /password = "\[hidden by GuardMe: password in terra(?:form|grunt)-(?:plan|show)\]"$/u, command);
    }
    for (const command of ["cat main.tf", "terraform fmt -diff"]) assert.deepEqual(await resultOf(command), [false, undefined, undefined], command);
    assert.match((await resultOf("terraform show -json p.out"))[1], /hidden by GuardMe/u);
  } finally {
    stopGuardMeSession(ctx);
  }
});

test("terraform output O12: a mark belongs to one call and old marks are dropped", async () => {
  assert.deepEqual(await withCallFacts(async () => "plain"), { result: "plain", listsEnvironment: false });
  const output = { source: "terraform-plan", bare: [] };
  for (let index = 0; index <= 256; index += 1) markShownOutput(`tf-${index}`, output);
  assert.deepEqual(["tf-0", "tf-1", "tf-1", "tf-256", undefined, 7].map(takeShownOutput), [undefined, output, undefined, output, undefined, undefined]);
  for (let index = 2; index < 256; index += 1) assert.equal(takeShownOutput(`tf-${index}`), output);
});

test("terraform output O14: an image with a version, '-all' commands, an error text and a key cut at its top are read too", async () => {
  for (const [command, source] of Object.entries({
    "docker run --rm -v \"$PWD\":/w -w /w hashicorp/terraform:1.9 plan": "terraform-plan", "docker run --rm ghcr.io/opentofu/opentofu:1.8 plan": "tofu-plan",
    "docker run --rm hashicorp/terraform@sha256:0000 show": "terraform-show", "terragrunt plan-all": "terragrunt-plan", "terragrunt output-all": "terragrunt-output",
  })) assert.equal(shownOutputSource(command), source, command);

  assert.equal(await shown('│ var.db_password is "synthetic-Var-Pw-1501"'), `│ var.db_password is "${mark("var.db_password")}"`);
  assert.equal(await shown(lines("  + name = \"/prod/db/password\"", "  + insecure_value = \"synthetic-Pair-1502\"")), lines("  + name = \"/prod/db/password\"", `  + insecure_value = "${mark("/prod/db/password")}"`));

  const body = ["A".repeat(20) + "b1".repeat(22), "Zk9".repeat(21) + "x", "c2lnbmF0dXJl"];
  const cut = lines("apply complete", ...body, "-----END RSA PRIVATE KEY-----", "region", "eu-central-1");
  const hidden = await shown(cut);
  for (const line of body) assert.ok(!hidden.includes(line), line);
  assert.match(hidden, /^apply complete\n[^]*\nregion\neu-central-1$/u);
});
