// Breadcrumb: qlens-kb / bundle / Schema 12 guidance and automation.
//! Public recipes retain their relative order, identifiers and applicability.
//! New strategies can be interleaved without replacing a shared strategy.

use super::{invalid, text, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum RecipeItem {
    New {
        new: Value,
    },
    Shared {
        recipe: String,
        strategies: Vec<Strategy>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Strategy {
    New {
        new: Value,
    },
    Shared {
        id: String,
        add: BTreeMap<String, Value>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipeTarget {
    recipe: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StrategyTarget {
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorNew {
    new: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorSharedRecipe {
    target: RecipeTarget,
    add_strategies: Vec<AuthorStrategy>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorSharedStrategy {
    target: StrategyTarget,
    #[serde(default)]
    add: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AuthorRecipeItem {
    New(AuthorNew),
    Shared(AuthorSharedRecipe),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AuthorStrategy {
    New(AuthorNew),
    Shared(AuthorSharedStrategy),
}

/// Returns `true` when `value` uses the author-facing typed recipe extension shape.
pub(super) fn is_author_format(value: &Value) -> bool {
    value.as_array().is_some_and(|rows| {
        !rows.is_empty()
            && rows.iter().any(|row| {
                row.as_object().is_some_and(|obj| {
                    obj.contains_key("target")
                        || obj.contains_key("new")
                        || obj.contains_key("add_strategies")
                })
            })
    })
}

/// Decodes author-facing `{ new }` / `{ target, add_strategies }` recipe entries.
pub(super) fn decode_author(value: Value, path: &str) -> Result<Vec<RecipeItem>> {
    let entries: Vec<AuthorRecipeItem> =
        serde_json::from_value(value).map_err(|source| crate::bundle::BundleError::Json {
            path: path.into(),
            source,
        })?;
    let items: Vec<RecipeItem> = entries
        .into_iter()
        .map(|entry| match entry {
            AuthorRecipeItem::New(item) => RecipeItem::New { new: item.new },
            AuthorRecipeItem::Shared(item) => RecipeItem::Shared {
                recipe: item.target.recipe,
                strategies: item
                    .add_strategies
                    .into_iter()
                    .map(|strategy| match strategy {
                        AuthorStrategy::New(new_strategy) => Strategy::New {
                            new: new_strategy.new,
                        },
                        AuthorStrategy::Shared(shared) => Strategy::Shared {
                            id: shared.target.id,
                            add: shared.add,
                        },
                    })
                    .collect(),
            },
        })
        .collect();
    validate(&items)?;
    Ok(items)
}

fn permitted(field: &str) -> bool {
    matches!(field, "snippets" | "patch" | "behavior_tests" | "tests")
}

pub(super) fn validate(items: &[RecipeItem]) -> Result<()> {
    if items.is_empty() {
        return Err(invalid("empty recipe extension"));
    }
    for item in items {
        match item {
            RecipeItem::New { new } => {
                text(new, "recipe")?;
            }
            RecipeItem::Shared { recipe, strategies } => {
                if recipe.is_empty() || strategies.is_empty() {
                    return Err(invalid("empty recipe reference"));
                }
                for strategy in strategies {
                    match strategy {
                        Strategy::New { new } => {
                            text(new, "id")?;
                        }
                        Strategy::Shared { id, add } => {
                            if id.is_empty() || add.keys().any(|name| !permitted(name)) {
                                return Err(invalid("invalid strategy reference or annotation"));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn array(value: &Value) -> Result<&[Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid("missing recipe list"))
}

fn named<'a>(items: &'a Value, key: &str, id: &str) -> Result<Option<&'a Value>> {
    Ok(array(items)?.iter().find(|row| row[key] == id))
}

pub(super) fn derive(prior: &Value, next: &Value) -> Result<Vec<RecipeItem>> {
    let mut items = Vec::new();
    for row in array(next)? {
        let recipe = text(row, "recipe")?;
        let Some(original) = named(prior, "recipe", recipe)? else {
            items.push(RecipeItem::New { new: row.clone() });
            continue;
        };
        let mut strategies = Vec::new();
        for strategy in array(&row["strategies"])? {
            let id = text(strategy, "id")?;
            if let Some(old) = named(&original["strategies"], "id", id)? {
                let add = strategy
                    .as_object()
                    .ok_or_else(|| invalid("expected strategy"))?
                    .iter()
                    .filter(|(key, _)| old.get(key.as_str()).is_none())
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect();
                strategies.push(Strategy::Shared {
                    id: id.to_owned(),
                    add,
                });
            } else {
                strategies.push(Strategy::New {
                    new: strategy.clone(),
                });
            }
        }
        items.push(RecipeItem::Shared {
            recipe: recipe.to_owned(),
            strategies,
        });
    }
    Ok(items)
}

fn extend_strategies(prior: &Value, items: Vec<Strategy>) -> Result<Value> {
    let mut shared = array(prior)?.iter();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        let strategy = match item {
            Strategy::New { new } => new,
            Strategy::Shared { id, add } => {
                let mut original = shared
                    .next()
                    .ok_or_else(|| invalid("extra strategy reference"))?
                    .clone();
                if text(&original, "id")? != id {
                    return Err(invalid("strategy identity or order differs"));
                }
                for (field, value) in add {
                    if !permitted(&field) || original.get(&field).is_some() {
                        return Err(invalid("unexpected or occupied strategy slot"));
                    }
                    original[field] = value;
                }
                original
            }
        };
        if !seen.insert(text(&strategy, "id")?.to_owned()) {
            return Err(invalid("duplicate strategy"));
        }
        out.push(strategy);
    }
    if shared.next().is_some() {
        return Err(invalid("missing strategy"));
    }
    Ok(Value::Array(out))
}

pub(super) fn apply(prior: Value, items: Vec<RecipeItem>) -> Result<Value> {
    let Value::Array(recipes) = prior else {
        return Err(invalid("expected recipe list"));
    };
    let mut shared = recipes.into_iter();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        let result = match item {
            RecipeItem::New { new } => new,
            RecipeItem::Shared { recipe, strategies } => {
                let mut row = shared
                    .next()
                    .ok_or_else(|| invalid("extra recipe reference"))?;
                if text(&row, "recipe")? != recipe {
                    return Err(invalid("recipe identity or order differs"));
                }
                row["strategies"] = extend_strategies(&row["strategies"], strategies)?;
                row
            }
        };
        if !seen.insert(text(&result, "recipe")?.to_owned()) {
            return Err(invalid("duplicate recipe"));
        }
        out.push(result);
    }
    if shared.next().is_some() {
        return Err(invalid("missing recipe"));
    }
    Ok(Value::Array(out))
}
