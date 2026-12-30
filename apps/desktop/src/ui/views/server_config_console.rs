//! `Server Properties`, `Whitelist & Console`, and `Game & Ports` (`T-082`, `GAME-008`,
//! `FR-002`, `FR-003`, `SRV-011`) views.

use std::collections::{BTreeMap, BTreeSet};

use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Stroke, Ui, Vec2};

use crate::ui::components::{
    card_header, chip_button, game_badge, icon_danger_button, icon_primary_button,
    icon_secondary_button, list_row, list_row_split, section_card, section_heading, status_badge,
    terminal_panel, StatusTone, CARD_GAP, INPUT_PORT_W, INPUT_SHORT_W, INPUT_STD_W, INPUT_WIDE_W,
};
use crate::ui::icons::Icon;
use crate::ui::state::{validate_mapping_row, ConfirmDialogState, DesktopUiState};
use crate::ui::theme::GttPalette;
use crate::ui::worker::{BridgeWorker, WorkerCommand};

enum PropWidget<'a> {
    Text { hint: &'a str },
    Bool,
    Select(&'a [&'a str]),
}

struct PropFieldSpec<'a> {
    key: &'a str,
    label: &'a str,
    widget: PropWidget<'a>,
}

const MC_SECTIONS: &[(&str, &[PropFieldSpec<'static>])] = &[
    (
        "Gameplay & Rules",
        &[
            PropFieldSpec {
                key: "motd",
                label: "Server MOTD",
                widget: PropWidget::Text {
                    hint: "Message shown in multiplayer list",
                },
            },
            PropFieldSpec {
                key: "gamemode",
                label: "Default Gamemode",
                widget: PropWidget::Select(&["survival", "creative", "adventure", "spectator"]),
            },
            PropFieldSpec {
                key: "difficulty",
                label: "Difficulty",
                widget: PropWidget::Select(&["peaceful", "easy", "normal", "hard"]),
            },
            PropFieldSpec {
                key: "hardcore",
                label: "Hardcore Mode",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "force-gamemode",
                label: "Force Default Gamemode on Join",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "pvp",
                label: "Allow PvP Combat",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "allow-flight",
                label: "Allow Flight",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "enable-command-block",
                label: "Enable Command Blocks",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "spawn-protection",
                label: "Spawn Protection Radius",
                widget: PropWidget::Text {
                    hint: "0-64 (default 16)",
                },
            },
        ],
    ),
    (
        "World & Spawning",
        &[
            PropFieldSpec {
                key: "level-seed",
                label: "World Seed",
                widget: PropWidget::Text {
                    hint: "Optional world generation seed",
                },
            },
            PropFieldSpec {
                key: "level-type",
                label: "World Type",
                widget: PropWidget::Select(&[
                    "minecraft:normal",
                    "minecraft:flat",
                    "minecraft:large_biomes",
                    "minecraft:amplified",
                    "minecraft:single_biome_surface",
                ]),
            },
            PropFieldSpec {
                key: "generate-structures",
                label: "Generate Structures",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "allow-nether",
                label: "Allow Nether",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "spawn-animals",
                label: "Spawn Animals",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "spawn-monsters",
                label: "Spawn Monsters",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "spawn-npcs",
                label: "Spawn Villagers (NPCs)",
                widget: PropWidget::Bool,
            },
        ],
    ),
    (
        "Performance & Limits",
        &[
            PropFieldSpec {
                key: "max-players",
                label: "Max Players",
                widget: PropWidget::Text {
                    hint: "1-1000 (default 20)",
                },
            },
            PropFieldSpec {
                key: "view-distance",
                label: "View Distance (Chunks)",
                widget: PropWidget::Text {
                    hint: "3-32 (default 10)",
                },
            },
            PropFieldSpec {
                key: "simulation-distance",
                label: "Simulation Distance (Chunks)",
                widget: PropWidget::Text {
                    hint: "3-32 (default 10)",
                },
            },
            PropFieldSpec {
                key: "entity-broadcast-range-percentage",
                label: "Entity Broadcast Range (%)",
                widget: PropWidget::Text {
                    hint: "10-1000 (default 100)",
                },
            },
            PropFieldSpec {
                key: "player-idle-timeout",
                label: "Idle Kick Timeout (Minutes, 0 = off)",
                widget: PropWidget::Text {
                    hint: "0 = disabled",
                },
            },
        ],
    ),
    (
        "Access & Whitelist",
        &[
            PropFieldSpec {
                key: "white-list",
                label: "Enable Whitelist",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "enforce-whitelist",
                label: "Enforce Whitelist Immediately",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "online-mode",
                label: "Online Mode (Mojang Auth)",
                widget: PropWidget::Bool,
            },
        ],
    ),
    (
        "Resource Pack",
        &[
            PropFieldSpec {
                key: "resource-pack",
                label: "Resource Pack URL",
                widget: PropWidget::Text {
                    hint: "Optional HTTPS resource pack URL",
                },
            },
            PropFieldSpec {
                key: "resource-pack-sha1",
                label: "Resource Pack SHA-1",
                widget: PropWidget::Text {
                    hint: "Optional 40-char hex SHA-1",
                },
            },
            PropFieldSpec {
                key: "require-resource-pack",
                label: "Require Resource Pack",
                widget: PropWidget::Bool,
            },
        ],
    ),
];

const TERRARIA_SECTIONS: &[(&str, &[PropFieldSpec<'static>])] = &[
    (
        "World & Gameplay",
        &[
            PropFieldSpec {
                key: "world_name",
                label: "World Name",
                widget: PropWidget::Text {
                    hint: "1-32 letters, numbers, spaces, _ or -",
                },
            },
            PropFieldSpec {
                key: "motd",
                label: "Server MOTD",
                widget: PropWidget::Text {
                    hint: "Welcome message on join",
                },
            },
            PropFieldSpec {
                key: "world_size",
                label: "Auto-Create World Size",
                widget: PropWidget::Select(&["small", "medium", "large"]),
            },
            PropFieldSpec {
                key: "difficulty",
                label: "World Difficulty",
                widget: PropWidget::Select(&["classic", "expert", "master", "journey"]),
            },
            PropFieldSpec {
                key: "max_players",
                label: "Max Players (1-255)",
                widget: PropWidget::Text { hint: "8" },
            },
            PropFieldSpec {
                key: "seed",
                label: "World Generation Seed",
                widget: PropWidget::Text {
                    hint: "Optional seed (blank = random)",
                },
            },
        ],
    ),
    (
        "Performance, Language & Anti-Cheat",
        &[
            PropFieldSpec {
                key: "secure",
                label: "Built-in Cheat Protection (secure=1)",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "slow_liquids",
                label: "Slow Liquid Settling (slowliquids=1)",
                widget: PropWidget::Bool,
            },
            PropFieldSpec {
                key: "language",
                label: "Server Language",
                widget: PropWidget::Select(&[
                    "en-US", "de-DE", "it-IT", "fr-FR", "es-ES", "ru-RU", "zh-Hans", "pt-BR",
                    "pl-PL",
                ]),
            },
            PropFieldSpec {
                key: "npc_stream",
                label: "NPC Stream Reduction (0-60)",
                widget: PropWidget::Text { hint: "60" },
            },
            PropFieldSpec {
                key: "priority",
                label: "Process Priority (0=Realtime .. 5=Idle)",
                widget: PropWidget::Text { hint: "1" },
            },
        ],
    ),
];

fn apply_kv_preset(props: &mut BTreeMap<String, String>, pairs: &[(&str, &str)]) {
    for &(k, v) in pairs {
        props.insert(k.to_owned(), v.to_owned());
    }
}

fn render_prop_widget(
    ui: &mut Ui,
    id_salt: &str,
    spec: &PropFieldSpec<'static>,
    val: &mut String,
    input_w: f32,
) {
    match spec.widget {
        PropWidget::Bool => {
            let mut checked = val.eq_ignore_ascii_case("true") || val.trim() == "1";
            let state_label = if checked { "Enabled" } else { "Disabled" };
            if ui.checkbox(&mut checked, state_label).changed() {
                *val = if checked {
                    "true".to_owned()
                } else {
                    "false".to_owned()
                };
            }
        }
        PropWidget::Select(choices) => {
            egui::ComboBox::from_id_salt(format!("{id_salt}_sel_{}", spec.key))
                .width(input_w.min(280.0))
                .selected_text(val.as_str())
                .show_ui(ui, |ui| {
                    for &choice in choices {
                        ui.selectable_value(val, choice.to_owned(), choice);
                    }
                });
        }
        PropWidget::Text { hint } => {
            ui.add(
                egui::TextEdit::singleline(val)
                    .hint_text(hint)
                    .desired_width(input_w),
            );
        }
    }
}

fn render_categorized_sections(
    ui: &mut Ui,
    p: GttPalette,
    id_salt: &str,
    sections: &[(&str, &[PropFieldSpec<'static>])],
    props: &mut BTreeMap<String, String>,
    filter: &str,
) {
    let filter_lc = filter.trim().to_ascii_lowercase();
    let mut known_keys = BTreeSet::new();

    for (sec_idx, &(sec_name, fields)) in sections.iter().enumerate() {
        for f in fields {
            known_keys.insert(f.key);
        }
        let matching: Vec<&PropFieldSpec<'static>> = fields
            .iter()
            .filter(|f| {
                filter_lc.is_empty()
                    || f.key.contains(&filter_lc)
                    || f.label.to_ascii_lowercase().contains(&filter_lc)
            })
            .collect();
        if matching.is_empty() {
            continue;
        }

        Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::CollapsingHeader::new(
                    RichText::new(format!("{sec_name} ({})", matching.len()))
                        .strong()
                        .size(14.5)
                        .color(p.text),
                )
                .id_salt(format!("{id_salt}_sec_{sec_idx}"))
                .default_open(sec_idx < 3 || !filter_lc.is_empty())
                .show(ui, |ui| {
                    ui.add_space(10.0);
                    let inner_w = ui.available_width();
                    if inner_w >= 620.0 {
                        let label_col_w = (inner_w * 0.44).clamp(260.0, 380.0);
                        let input_w = (inner_w - label_col_w - 28.0).clamp(220.0, 420.0);
                        egui::Grid::new(format!("{id_salt}_grid_{sec_idx}"))
                            .num_columns(2)
                            .min_col_width(label_col_w)
                            .spacing([24.0, 14.0])
                            .show(ui, |ui| {
                                for spec in matching {
                                    let val = props.entry(spec.key.to_owned()).or_default();
                                    ui.vertical(|ui| {
                                        ui.set_min_width(label_col_w);
                                        ui.spacing_mut().item_spacing.y = 3.0;
                                        ui.label(RichText::new(spec.label).color(p.text));
                                        ui.label(
                                            RichText::new(spec.key)
                                                .monospace()
                                                .small()
                                                .color(p.text_muted),
                                        );
                                    });
                                    render_prop_widget(ui, id_salt, spec, val, input_w);
                                    ui.end_row();
                                }
                            });
                    } else {
                        let input_w = (inner_w - 8.0).clamp(180.0, 420.0);
                        for (idx, spec) in matching.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(10.0);
                            }
                            let val = props.entry(spec.key.to_owned()).or_default();
                            ui.label(RichText::new(spec.label).color(p.text));
                            ui.label(
                                RichText::new(spec.key)
                                    .monospace()
                                    .small()
                                    .color(p.text_muted),
                            );
                            ui.add_space(4.0);
                            render_prop_widget(ui, id_salt, spec, val, input_w);
                        }
                    }
                });
            });
        ui.add_space(12.0);
    }

    // Any extra/unknown keys returned by the backend stay editable in a fallback section.
    let extra_keys: Vec<String> = props
        .keys()
        .filter(|k| !known_keys.contains(k.as_str()))
        .filter(|k| filter_lc.is_empty() || k.to_ascii_lowercase().contains(&filter_lc))
        .cloned()
        .collect();
    if !extra_keys.is_empty() {
        Frame::NONE
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::CollapsingHeader::new(
                    RichText::new(format!("Additional Properties ({})", extra_keys.len()))
                        .strong()
                        .size(14.5)
                        .color(p.text),
                )
                .id_salt(format!("{id_salt}_sec_extra"))
                .default_open(false)
                .show(ui, |ui| {
                    ui.add_space(10.0);
                    let inner_w = ui.available_width();
                    let label_col_w = (inner_w * 0.44).clamp(240.0, 380.0);
                    let input_w = (inner_w - label_col_w - 28.0).clamp(200.0, 420.0);
                    egui::Grid::new(format!("{id_salt}_grid_extra"))
                        .num_columns(2)
                        .min_col_width(label_col_w)
                        .spacing([24.0, 12.0])
                        .show(ui, |ui| {
                            for k in extra_keys {
                                if let Some(v) = props.get_mut(&k) {
                                    ui.label(RichText::new(&k).monospace().color(p.text));
                                    ui.add(egui::TextEdit::singleline(v).desired_width(input_w));
                                    ui.end_row();
                                }
                            }
                        });
                });
            });
    }
}

/// Render a categorized, typed Minecraft `server.properties` editor with Quick Presets.
pub fn render_minecraft_properties_editor(
    ui: &mut Ui,
    p: GttPalette,
    id_salt: &str,
    props: &mut BTreeMap<String, String>,
    filter: &str,
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
        ui.label(RichText::new("Quick Presets:").strong().color(p.text_muted));
        if chip_button(ui, p, "SMP (Friends)", false).clicked() {
            apply_kv_preset(
                props,
                &[
                    ("gamemode", "survival"),
                    ("difficulty", "normal"),
                    ("hardcore", "false"),
                    ("pvp", "true"),
                    ("white-list", "true"),
                    ("enforce-whitelist", "true"),
                    ("online-mode", "true"),
                    ("max-players", "10"),
                    ("allow-flight", "false"),
                    ("enable-command-block", "false"),
                    ("spawn-protection", "16"),
                    ("view-distance", "10"),
                    ("simulation-distance", "10"),
                ],
            );
        }
        if chip_button(ui, p, "Creative Sandbox", false).clicked() {
            apply_kv_preset(
                props,
                &[
                    ("gamemode", "creative"),
                    ("difficulty", "peaceful"),
                    ("hardcore", "false"),
                    ("pvp", "false"),
                    ("allow-flight", "true"),
                    ("enable-command-block", "true"),
                    ("spawn-monsters", "false"),
                    ("max-players", "10"),
                ],
            );
        }
        if chip_button(ui, p, "Hardcore", false).clicked() {
            apply_kv_preset(
                props,
                &[
                    ("gamemode", "survival"),
                    ("difficulty", "hard"),
                    ("hardcore", "true"),
                    ("pvp", "true"),
                    ("white-list", "true"),
                    ("enforce-whitelist", "true"),
                    ("online-mode", "true"),
                    ("max-players", "8"),
                ],
            );
        }
        if chip_button(ui, p, "Vanilla Defaults", false).clicked() {
            apply_kv_preset(
                props,
                &[
                    ("gamemode", "survival"),
                    ("difficulty", "easy"),
                    ("hardcore", "false"),
                    ("pvp", "true"),
                    ("white-list", "false"),
                    ("enforce-whitelist", "false"),
                    ("online-mode", "true"),
                    ("max-players", "20"),
                    ("allow-flight", "false"),
                    ("enable-command-block", "false"),
                    ("spawn-protection", "16"),
                    ("view-distance", "10"),
                    ("simulation-distance", "10"),
                    ("spawn-animals", "true"),
                    ("spawn-monsters", "true"),
                    ("spawn-npcs", "true"),
                    ("generate-structures", "true"),
                    ("allow-nether", "true"),
                ],
            );
        }
    });
    ui.add_space(14.0);
    render_categorized_sections(ui, p, id_salt, MC_SECTIONS, props, filter);
}

/// Render a categorized, typed Terraria / tModLoader `serverconfig.txt` editor with Quick Presets.
pub fn render_terraria_properties_editor(
    ui: &mut Ui,
    p: GttPalette,
    id_salt: &str,
    props: &mut BTreeMap<String, String>,
    filter: &str,
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
        ui.label(RichText::new("Quick Presets:").strong().color(p.text_muted));
        if chip_button(ui, p, "Classic Co-op", false).clicked() {
            apply_kv_preset(
                props,
                &[
                    ("difficulty", "classic"),
                    ("world_size", "medium"),
                    ("max_players", "8"),
                    ("secure", "true"),
                ],
            );
        }
        if chip_button(ui, p, "Expert Co-op", false).clicked() {
            apply_kv_preset(
                props,
                &[
                    ("difficulty", "expert"),
                    ("world_size", "large"),
                    ("max_players", "8"),
                    ("secure", "true"),
                ],
            );
        }
        if chip_button(ui, p, "Master Challenge", false).clicked() {
            apply_kv_preset(
                props,
                &[
                    ("difficulty", "master"),
                    ("world_size", "large"),
                    ("max_players", "8"),
                    ("secure", "true"),
                ],
            );
        }
        if chip_button(ui, p, "Journey Sandbox", false).clicked() {
            apply_kv_preset(
                props,
                &[
                    ("difficulty", "journey"),
                    ("world_size", "medium"),
                    ("max_players", "8"),
                    ("secure", "true"),
                ],
            );
        }
    });
    ui.add_space(14.0);
    render_categorized_sections(ui, p, id_salt, TERRARIA_SECTIONS, props, filter);
}

/// Render the `Server Properties` view (`server.properties` categorized 27-field editor).
pub fn render_server_properties(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    section_card(ui, p, |ui| {
        card_header(
            ui,
            p,
            Icon::Sliders,
            "Minecraft server.properties (Default Managed Server)",
            Some(
                "Protected security keys (server-ip=127.0.0.1, enable-rcon=false, enable-query=false, \
                 online-mode=true) are enforced automatically by the server manager.",
            ),
            |ui| {
                if icon_primary_button(
                    ui,
                    p,
                    Icon::Save,
                    "Save Properties",
                    !state.mc_properties.is_empty(),
                )
                .clicked()
                {
                    let patch: serde_json::Map<String, serde_json::Value> = state
                        .mc_properties
                        .iter()
                        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                        .collect();
                    state.busy_label = Some("Saving server.properties...".to_owned());
                    worker.send(WorkerCommand::InvokeJson {
                        tag: "legacy_server_settings_save".to_owned(),
                        method: "POST",
                        path: "/api/engine/server/settings".to_owned(),
                        body: Some(serde_json::Value::Object(patch)),
                    });
                }
                if icon_secondary_button(ui, p, Icon::Refresh, "Reload from Disk", true).clicked() {
                    state.busy_label = Some("Loading server.properties...".to_owned());
                    worker.send(WorkerCommand::InvokeJson {
                        tag: "legacy_server_settings_get".to_owned(),
                        method: "GET",
                        path: "/api/engine/server/settings".to_owned(),
                        body: None,
                    });
                }
            },
        );

        if state.mc_properties.is_empty() {
            ui.label(
                RichText::new(
                    "No properties loaded yet. Click 'Reload from Disk' (or create a server in My Servers).",
                )
                .color(p.text_muted),
            );
        } else {
            let filter = state.global_filter.clone();
            render_minecraft_properties_editor(
                ui,
                p,
                "legacy_mc_props",
                &mut state.mc_properties,
                &filter,
            );
        }
    });
}

/// Render the `Whitelist & Console` view (`SRV-011`).
pub fn render_server_console(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    // Whitelist card
    section_card(ui, p, |ui| {
        card_header(ui, p, Icon::ShieldUser, "Player Whitelist", None, |ui| {
            if icon_secondary_button(ui, p, Icon::Refresh, "Refresh Whitelist & Logs", true)
                .clicked()
            {
                worker.send(WorkerCommand::RefreshServerLive { slug: None });
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Minecraft Username:").color(p.text));
            ui.add(
                egui::TextEdit::singleline(&mut state.whitelist_username_input)
                    .hint_text("Player username")
                    .desired_width(INPUT_STD_W),
            );
            if icon_primary_button(
                ui,
                p,
                Icon::Plus,
                "Add to Whitelist",
                !state.whitelist_username_input.trim().is_empty(),
            )
            .clicked()
            {
                let name = state.whitelist_username_input.trim().to_owned();
                state.whitelist_username_input.clear();
                worker.send(WorkerCommand::InvokeJson {
                    tag: "whitelist_cmd".to_owned(),
                    method: "POST",
                    path: "/api/engine/server/console".to_owned(),
                    body: Some(serde_json::json!({ "command": format!("whitelist add {name}") })),
                });
            }
        });
        ui.add_space(8.0);
        if state.whitelist_entries.is_empty() {
            ui.label(
                RichText::new("No whitelisted players found in whitelist.json.")
                    .color(p.text_muted),
            );
        } else {
            for entry in state.whitelist_entries.clone() {
                let name = entry
                    .get("name")
                    .and_then(|v| v.as_str())
                    .or_else(|| entry.as_str())
                    .unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                list_row_split(
                    ui,
                    p,
                    |ui| {
                        ui.label(RichText::new(name).monospace().strong().color(p.text));
                    },
                    |ui| {
                        if icon_danger_button(ui, p, Icon::Trash, "Remove", true).clicked() {
                            worker.send(WorkerCommand::InvokeJson {
                                tag: "whitelist_cmd".to_owned(),
                                method: "POST",
                                path: "/api/engine/server/console".to_owned(),
                                body: Some(serde_json::json!({
                                    "command": format!("whitelist remove {name}")
                                })),
                            });
                        }
                    },
                );
            }
        }
    });

    ui.add_space(CARD_GAP);
    // Live Console card
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::Terminal,
            "Live Server Console (Redacted)",
            None,
        );
        terminal_panel(
            ui,
            p,
            "legacy_console_scroll",
            &state.console_logs,
            "No console output yet. Start a managed server to stream logs.",
            280.0,
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut state.console_command_input)
                    .hint_text("Enter console command (e.g. list, whitelist reload, save-all)")
                    .desired_width(INPUT_WIDE_W),
            );
            let submit = icon_primary_button(
                ui,
                p,
                Icon::Play,
                "Send",
                !state.console_command_input.trim().is_empty(),
            )
            .clicked()
                || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if submit && !state.console_command_input.trim().is_empty() {
                let cmd = state.console_command_input.trim().to_owned();
                state.console_command_input.clear();
                worker.send(WorkerCommand::InvokeJson {
                    tag: "legacy_console_cmd".to_owned(),
                    method: "POST",
                    path: "/api/engine/server/console".to_owned(),
                    body: Some(serde_json::json!({ "command": cmd })),
                });
            }
        });
    });
}

/// Render the `Game & Ports` view (`T-082`, `FR-002`, `FR-003`, `GAME-008`, `SEC-006`).
pub fn render_local_config(
    ui: &mut Ui,
    p: GttPalette,
    state: &mut DesktopUiState,
    worker: &BridgeWorker,
) {
    section_card(ui, p, |ui| {
        section_heading(ui, p, Icon::Ports, "1. Choose Game Profile", None);
        ui.add_space(8.0);

        let filter = state.global_filter.trim().to_ascii_lowercase();
        let profiles = state.profiles.clone();
        ui.horizontal_wrapped(|ui| {
            for prof in &profiles {
                if !filter.is_empty()
                    && !prof.display_name.to_ascii_lowercase().contains(&filter)
                    && !prof.id.to_ascii_lowercase().contains(&filter)
                {
                    continue;
                }
                let selected = state.selected_profile_id == prof.id;
                if chip_button(ui, p, &prof.display_name, selected).clicked() && !selected {
                    state.select_profile(&prof.id);
                    state.push_toast(format!("Selected profile: {}", prof.display_name), false);
                }
            }
        });

        if let Some(prof) = state
            .profiles
            .iter()
            .find(|pr| pr.id == state.selected_profile_id)
        {
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                game_badge(ui, p, &prof.id);
                ui.label(
                    RichText::new(format!("Profile ID: {}", prof.id))
                        .monospace()
                        .color(p.text_muted),
                );
                let l2_note = if prof.id == "l4d1" {
                    "Manual dedicated server setup required"
                } else {
                    "Profile ready for local hosting"
                };
                status_badge(ui, p, StatusTone::Info, l2_note);
            });
        }
    });

    ui.add_space(CARD_GAP);
    section_card(ui, p, |ui| {
        section_heading(
            ui,
            p,
            Icon::Lock,
            "2. Local Target Mappings (Loopback Default)",
            Some(
                "Local host addresses and ports stay strictly inside this desktop engine and are \
                 never sent to the control plane or relay. Optional mappings (Query/RCON) \
                 stay off by default.",
            ),
        );

        let mut pending_optional_confirm: Option<(String, String)> = None;
        for row in &mut state.mapping_rows {
            list_row(ui, p, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let was_enabled = row.enabled;
                    let label = if row.optional {
                        format!(
                            "{} ({}) [Optional — off by default]",
                            row.mapping_key, row.protocol
                        )
                    } else {
                        format!("{} ({}) [Primary]", row.mapping_key, row.protocol)
                    };
                    if ui
                        .checkbox(&mut row.enabled, RichText::new(label).strong())
                        .changed()
                        && row.optional
                        && !was_enabled
                        && row.enabled
                    {
                        // Require explicit risk confirmation before enabling optional ports (`GAME-008`).
                        row.enabled = false;
                        pending_optional_confirm = Some((
                            row.mapping_key.clone(),
                            format!(
                                "Exposing {} can allow remote status queries or administrative commands. Only enable if you have a strong password and intend to share it.",
                                row.mapping_key
                            ),
                        ));
                    }
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Local Host:").color(p.text));
                    ui.add(
                        egui::TextEdit::singleline(&mut row.local_host)
                            .desired_width(INPUT_SHORT_W),
                    );
                    ui.label(RichText::new("Port:").color(p.text));
                    ui.add(
                        egui::TextEdit::singleline(&mut row.local_port_text)
                            .desired_width(INPUT_PORT_W),
                    );
                    ui.checkbox(
                        &mut row.confirm_non_loopback,
                        "Confirm non-loopback LAN target",
                    );
                });
                match validate_mapping_row(row) {
                    Ok(_) => {
                        row.validation_error = None;
                    }
                    Err(err) => {
                        row.validation_error = Some(err.clone());
                        ui.add_space(4.0);
                        ui.label(RichText::new(format!("✖ {err}")).color(p.error).small());
                    }
                }
            });
        }

        if let Some((key, warning)) = pending_optional_confirm {
            state.confirm_dialog = Some(ConfirmDialogState::EnableOptionalMapping {
                mapping_key: key,
                risk_warning: warning,
            });
        }

        ui.add_space(8.0);
        let all_valid = state
            .mapping_rows
            .iter()
            .all(|r| validate_mapping_row(r).is_ok());
        ui.horizontal(|ui| {
            if icon_primary_button(
                ui,
                p,
                Icon::Save,
                "Save & Apply Local Configuration",
                all_valid,
            )
            .clicked()
            {
                let mappings_json: Vec<serde_json::Value> = state
                    .mapping_rows
                    .iter()
                    .filter_map(|r| {
                        let port = validate_mapping_row(r).ok()?;
                        Some(serde_json::json!({
                            "mapping_key": r.mapping_key,
                            "local_host": r.local_host.trim(),
                            "local_port": port,
                            "enabled": r.enabled,
                            "confirm_non_loopback": r.confirm_non_loopback,
                        }))
                    })
                    .collect();
                state.busy_label = Some("Applying local target configuration...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "engine_configure".to_owned(),
                    method: "POST",
                    path: "/api/engine/configure".to_owned(),
                    body: Some(serde_json::json!({
                        "profile_id": state.selected_profile_id,
                        "mappings": mappings_json,
                    })),
                });
            }
            if icon_secondary_button(ui, p, Icon::Diagnostics, "Probe Local Server Now", true)
                .clicked()
            {
                state.busy_label = Some("Probing local game server...".to_owned());
                worker.send(WorkerCommand::InvokeJson {
                    tag: "engine_probe".to_owned(),
                    method: "POST",
                    path: "/api/engine/probe".to_owned(),
                    body: Some(serde_json::json!({})),
                });
            }
        });
    });
}
