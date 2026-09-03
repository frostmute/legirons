use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub tool: String,
    pub operation: String,
    pub argv: Vec<String>,
    pub cwd: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    AllowAndLog,
    RequireApproval { rule_id: String, reason: String },
    Deny { rule_id: String, reason: String },
}

pub struct PolicyEngine;
pub fn git_operation(argv: &[String]) -> String {
    let mut index = usize::from(argv.first().is_some_and(|argument| argument == "git"));
    while let Some(argument) = argv.get(index).map(String::as_str) {
        match argument {
            "--" => {
                return argv
                    .get(index + 1)
                    .map_or_else(String::new, |value| value.to_ascii_lowercase());
            }
            "--no-pager"
            | "--paginate"
            | "-p"
            | "-P"
            | "--no-replace-objects"
            | "--bare"
            | "--literal-pathspecs"
            | "--no-literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
            | "--no-optional-locks" => index += 1,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path"
            | "--config-env" | "--super-prefix" => {
                if argv.get(index + 1).is_none() {
                    return String::new();
                }
                index += 2;
            }
            value if (value.starts_with("-C") || value.starts_with("-c")) && value.len() > 2 => {
                index += 1;
            }
            value
                if [
                    "--git-dir=",
                    "--work-tree=",
                    "--namespace=",
                    "--exec-path=",
                    "--config-env=",
                    "--super-prefix=",
                ]
                .iter()
                .any(|prefix| value.starts_with(prefix)) =>
            {
                index += 1;
            }
            value => return value.to_ascii_lowercase(),
        }
    }
    String::new()
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self
    }

    pub fn evaluate(&self, action: &Action) -> Decision {
        if !action.tool.eq_ignore_ascii_case("git") {
            return Decision::Deny {
                rule_id: "tool.unsupported".to_owned(),
                reason: "only git interception is supported".to_owned(),
            };
        }

        match action.operation.to_ascii_lowercase().as_str() {
            "status" | "diff" | "log" | "show" | "branch" | "rev-parse" => Decision::Allow,
            "add" | "commit" | "checkout" | "switch" | "restore" => Decision::AllowAndLog,
            "push" => Decision::RequireApproval {
                rule_id: "git.push".to_owned(),
                reason: "remote repository modification requires explicit operator approval"
                    .to_owned(),
            },
            _ => Decision::AllowAndLog,
        }
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}
