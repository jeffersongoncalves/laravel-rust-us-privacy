//! US state privacy laws (Virginia, Colorado, Connecticut, Texas, Oregon and the rest) for Laravel
//! for Rust, on the [`laravel_rust_privacy`] engine: personal and sensitive data, the kind of
//! sensitive data and whether a column is sold or used for targeted advertising or profiling,
//! typed on each column; the rules of each state law (thresholds, deadlines, appeals, sensitive
//! data, universal opt-out, assessments, minors, rights), the strictest combination of them, and
//! the visitor's state from the request. California has its own suite: laravel-rust-ccpa.
//!
//! Inventory, export, anonymization, retention, the audit log, the consent ledger and
//! k-anonymity are the engine's: use them through [`privacy`].

use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::Request;
use laravel::time::civil::{Date, date};
use laravel::time::{Timestamp, ToSpan, tz::TimeZone};

pub use laravel_rust_privacy as privacy;
pub use laravel_rust_privacy::{Field, ModelSpec, Strategy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataCategory {
    /// Information linked or reasonably linkable to an identified or identifiable individual.
    Personal,
    /// See [`SensitiveType`]: most states require opt-in consent to process it, Utah and Iowa
    /// notice and a right to opt out, Maryland only what is strictly necessary.
    Sensitive,
}

impl DataCategory {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Sensitive => "sensitive",
        }
    }
}

/// Kinds of sensitive data in the state laws. Every state lists the first nine; the others
/// appear in some states only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveType {
    RacialOrEthnicOrigin,
    ReligiousBeliefs,
    /// Mental or physical health condition or diagnosis.
    Health,
    SexLifeOrOrientation,
    CitizenshipOrImmigration,
    Genetic,
    /// Processed to uniquely identify a person.
    Biometric,
    /// Personal data of a known child under 13.
    KnownChild,
    /// Within a 1,750-foot radius.
    PreciseGeolocation,
    /// E.g. Oregon, Delaware, Maryland, New Jersey.
    NationalOrigin,
    /// E.g. Oregon, Delaware, Maryland, New Jersey, Connecticut.
    TransgenderOrNonbinaryStatus,
    /// E.g. Oregon, Connecticut.
    CrimeVictimStatus,
    /// E.g. New Jersey, Connecticut: account number with access code.
    FinancialAccount,
    /// E.g. Connecticut.
    GovernmentIdentifier,
    /// E.g. New Jersey, Maryland.
    UnionMembership,
    /// E.g. Colorado, Connecticut, Montana.
    NeuralData,
    /// Consumer health data, e.g. Connecticut, Maryland.
    ConsumerHealth,
}

impl SensitiveType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RacialOrEthnicOrigin => "racial_or_ethnic_origin",
            Self::ReligiousBeliefs => "religious_beliefs",
            Self::Health => "health",
            Self::SexLifeOrOrientation => "sex_life_or_orientation",
            Self::CitizenshipOrImmigration => "citizenship_or_immigration",
            Self::Genetic => "genetic",
            Self::Biometric => "biometric",
            Self::KnownChild => "known_child",
            Self::PreciseGeolocation => "precise_geolocation",
            Self::NationalOrigin => "national_origin",
            Self::TransgenderOrNonbinaryStatus => "transgender_or_nonbinary_status",
            Self::CrimeVictimStatus => "crime_victim_status",
            Self::FinancialAccount => "financial_account",
            Self::GovernmentIdentifier => "government_identifier",
            Self::UnionMembership => "union_membership",
            Self::NeuralData => "neural_data",
            Self::ConsumerHealth => "consumer_health",
        }
    }
}

/// US details on a privacy [`Field`]: they show in the inventory (`privacy:inventory`).
pub trait UsField {
    /// `category`: personal (default when unset) or sensitive.
    #[must_use]
    fn category(self, category: DataCategory) -> Self;
    /// `sensitive_type`; also makes the column sensitive data.
    #[must_use]
    fn sensitive_type(self, kind: SensitiveType) -> Self;
    #[must_use]
    fn purpose(self, purpose: &str) -> Self;
    /// `sold`: true. The column is sold.
    #[must_use]
    fn sold(self) -> Self;
    /// `targeted_advertising`: true.
    #[must_use]
    fn targeted_advertising(self) -> Self;
    /// `profiling`: true, in furtherance of decisions with legal or similarly significant effects.
    #[must_use]
    fn profiling(self) -> Self;
}

impl UsField for Field {
    fn category(self, category: DataCategory) -> Self {
        self.detail("category", category.as_str())
    }

    fn sensitive_type(self, kind: SensitiveType) -> Self {
        self.detail("category", DataCategory::Sensitive.as_str())
            .detail("sensitive_type", kind.as_str())
    }

    fn purpose(self, purpose: &str) -> Self {
        self.detail("purpose", purpose)
    }

    fn sold(self) -> Self {
        self.detail("sold", "true")
    }

    fn targeted_advertising(self) -> Self {
        self.detail("targeted_advertising", "true")
    }

    fn profiling(self) -> Self {
        self.detail("profiling", "true")
    }
}

/// How a state treats sensitive data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sensitive {
    /// Notice and a right to opt out (Utah, Iowa).
    OptOut,
    /// Consent first.
    OptIn,
    /// Only what is strictly necessary (Maryland).
    StrictlyNecessary,
}

/// What a state requires before targeted advertising or sale for known minors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MinorRule {
    Consent,
    Prohibited,
}

/// Who a law covers. A controller is covered when any line matches; `revenue`, when set, must
/// also be exceeded.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Thresholds {
    /// Personal data of at least this many consumers a year (`Some(0)` = no count: Texas,
    /// Nebraska).
    pub consumers: Option<u64>,
    /// ...or of this many consumers while deriving...
    pub consumers_with_sale: Option<u64>,
    /// ...at least this % of gross revenue from selling personal data (0 = any revenue or
    /// discount).
    pub sale_revenue_share: f64,
    /// Annual gross revenue in USD that must also be exceeded (Utah, Tennessee).
    pub revenue: Option<u64>,
    /// Covered whenever it processes sensitive data (Connecticut).
    pub any_sensitive: bool,
    /// Covered whenever it sells personal data (Connecticut).
    pub any_sale: bool,
}

/// Your numbers, for [`StateRules::applies`].
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Controller {
    /// Consumers whose personal data you process a year.
    pub consumers: u64,
    /// Of those, consumers while you derive revenue from selling personal data.
    pub consumers_while_selling: u64,
    /// % of gross revenue from selling personal data.
    pub sale_revenue_share: f64,
    /// Annual gross revenue in USD.
    pub revenue: u64,
    pub processes_sensitive: bool,
    pub sells: bool,
}

/// The rules of one state law, or the strictest combination of several.
#[derive(Debug, Clone, PartialEq)]
pub struct StateRules {
    pub code: String,
    pub name: String,
    pub law: String,
    pub citation: String,
    pub effective: Date,
    pub thresholds: Thresholds,
    /// Deadline to answer a request, extendable once by `extension_days`.
    pub response_days: i64,
    pub extension_days: i64,
    /// Deadline to decide an appeal of a refusal (`None` = no appeal).
    pub appeal_days: Option<i64>,
    pub appeal_extension_days: i64,
    pub sensitive: Sensitive,
    /// From when an opt-out preference signal (Global Privacy Control) must be honored.
    pub universal_opt_out: Option<Date>,
    /// Data protection assessments for targeted advertising, sale, profiling, sensitive data.
    pub assessments: bool,
    /// Known consumers under this age: consent (or a ban) for targeted advertising and sale.
    pub minor_age: u32,
    pub minor_rule: MinorRule,
    pub rights: Vec<String>,
}

impl StateRules {
    #[must_use]
    pub fn in_force(&self, on: Date) -> bool {
        self.effective <= on
    }

    #[must_use]
    pub fn has_right(&self, right: &str) -> bool {
        self.rights.iter().any(|r| r == right)
    }

    #[must_use]
    pub fn has_appeals(&self) -> bool {
        self.appeal_days.is_some()
    }

    /// Whether an opt-out preference signal such as Global Privacy Control must be honored.
    #[must_use]
    pub fn requires_universal_opt_out(&self, on: Date) -> bool {
        self.universal_opt_out.is_some_and(|from| from <= on)
    }

    /// Processing sensitive data needs the consumer's consent first.
    #[must_use]
    pub fn sensitive_needs_consent(&self) -> bool {
        self.sensitive != Sensitive::OptOut
    }

    /// Whether a controller with these numbers is covered. The SBA small business exemption of
    /// Texas and Nebraska is not checked: they have no count.
    #[must_use]
    pub fn applies(&self, controller: &Controller) -> bool {
        let t = &self.thresholds;
        if t.revenue
            .is_some_and(|revenue| controller.revenue <= revenue)
        {
            return false;
        }
        if (t.any_sensitive && controller.processes_sensitive) || (t.any_sale && controller.sells) {
            return true;
        }
        if t.consumers.is_some_and(|min| controller.consumers >= min) {
            return true;
        }
        match t.consumers_with_sale {
            Some(min) if controller.consumers_while_selling >= min => {
                if t.sale_revenue_share == 0.0 {
                    controller.sale_revenue_share > 0.0
                } else {
                    controller.sale_revenue_share >= t.sale_revenue_share
                }
            }
            _ => false,
        }
    }

    /// Deadline for a request received at `received`, with the extension when `extended`.
    ///
    /// # Errors
    ///
    /// When the date overflows.
    pub fn request_deadline(
        &self,
        received: Timestamp,
        extended: bool,
    ) -> laravel::Result<Timestamp> {
        let days = self.response_days + if extended { self.extension_days } else { 0 };
        add_days(received, days)
    }

    /// Deadline for an appeal received at `received`, `None` when the state has no appeals.
    ///
    /// # Errors
    ///
    /// When the date overflows.
    pub fn appeal_deadline(
        &self,
        received: Timestamp,
        extended: bool,
    ) -> laravel::Result<Option<Timestamp>> {
        self.appeal_days
            .map(|days| {
                let extra = if extended {
                    self.appeal_extension_days
                } else {
                    0
                };
                add_days(received, days + extra)
            })
            .transpose()
    }

    /// The strictest combination: shortest deadlines, appeals with the shortest window, consent
    /// for sensitive data (strictly necessary if any state says so), universal opt-out honored,
    /// every right. `None` without states.
    #[must_use]
    pub fn strictest(states: &[Self]) -> Option<Self> {
        let first = states.first()?;
        let appeals: Vec<&Self> = states.iter().filter(|s| s.has_appeals()).collect();
        let mut rights: Vec<String> = Vec::new();
        for right in states.iter().flat_map(|s| &s.rights) {
            if !rights.contains(right) {
                rights.push(right.clone());
            }
        }
        let codes: Vec<&str> = states.iter().map(|s| s.code.as_str()).collect();
        Some(Self {
            code: "US".into(),
            name: format!("Strictest of {}", codes.join(", ")),
            law: "Strictest combination of the state laws".into(),
            citation: String::new(),
            effective: states
                .iter()
                .map(|s| s.effective)
                .min()
                .unwrap_or(first.effective),
            thresholds: Thresholds {
                consumers: Some(0),
                ..Thresholds::default()
            },
            response_days: states.iter().map(|s| s.response_days).min().unwrap_or(0),
            extension_days: states.iter().map(|s| s.extension_days).min().unwrap_or(0),
            appeal_days: appeals.iter().filter_map(|s| s.appeal_days).min(),
            appeal_extension_days: appeals
                .iter()
                .map(|s| s.appeal_extension_days)
                .min()
                .unwrap_or(0),
            sensitive: states
                .iter()
                .map(|s| s.sensitive)
                .max()
                .unwrap_or(first.sensitive),
            universal_opt_out: states.iter().filter_map(|s| s.universal_opt_out).min(),
            assessments: states.iter().any(|s| s.assessments),
            minor_age: states.iter().map(|s| s.minor_age).max().unwrap_or(13),
            minor_rule: states
                .iter()
                .map(|s| s.minor_rule)
                .max()
                .unwrap_or(first.minor_rule),
            rights,
        })
    }
}

fn add_days(at: Timestamp, days: i64) -> laravel::Result<Timestamp> {
    Ok(at
        .to_zoned_datetime(TimeZone::UTC)
        .checked_add(days.days())?
        .timestamp())
}

const RIGHTS: [&str; 7] = [
    "access",
    "correct",
    "delete",
    "portability",
    "opt_out_sale",
    "opt_out_targeted_advertising",
    "opt_out_profiling",
];

fn rights(extra: &[&str]) -> Vec<String> {
    RIGHTS
        .iter()
        .chain(extra)
        .map(|r| (*r).to_owned())
        .collect()
}

fn thresholds(consumers: u64, with_sale: u64, share: f64) -> Thresholds {
    Thresholds {
        consumers: Some(consumers),
        consumers_with_sale: Some(with_sale),
        sale_revenue_share: share,
        ..Thresholds::default()
    }
}

/// The Virginia model most states follow.
fn virginia_model(
    code: &str,
    name: &str,
    law: &str,
    citation: &str,
    effective: Date,
    thresholds: Thresholds,
) -> StateRules {
    StateRules {
        code: code.into(),
        name: name.into(),
        law: law.into(),
        citation: citation.into(),
        effective,
        thresholds,
        response_days: 45,
        extension_days: 45,
        appeal_days: Some(60),
        appeal_extension_days: 0,
        sensitive: Sensitive::OptIn,
        universal_opt_out: None,
        assessments: true,
        minor_age: 13,
        minor_rule: MinorRule::Consent,
        rights: rights(&[]),
    }
}

/// Every state law, as compiled in November 2026 from the statutes and the attorney general
/// guidance. Laws change: verify with counsel and override what you need in [`UsPrivacyConfig`].
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn default_states() -> Vec<StateRules> {
    let va = virginia_model;
    let limited = vec![
        "access".to_owned(),
        "delete".into(),
        "portability".into(),
        "opt_out_sale".into(),
        "opt_out_targeted_advertising".into(),
    ];
    vec![
        va(
            "VA",
            "Virginia",
            "Virginia Consumer Data Protection Act",
            "Va. Code §59.1-575 et seq.",
            date(2023, 1, 1),
            thresholds(100_000, 25_000, 50.0),
        ),
        StateRules {
            appeal_days: Some(45),
            appeal_extension_days: 60,
            universal_opt_out: Some(date(2024, 7, 1)),
            minor_age: 18,
            ..va(
                "CO",
                "Colorado",
                "Colorado Privacy Act",
                "C.R.S. §6-1-1301 et seq.",
                date(2023, 7, 1),
                thresholds(100_000, 25_000, 0.0),
            )
        },
        StateRules {
            universal_opt_out: Some(date(2025, 1, 1)),
            minor_age: 18,
            ..va(
                "CT",
                "Connecticut",
                "Connecticut Data Privacy Act",
                "Conn. Gen. Stat. §42-515 et seq.",
                date(2023, 7, 1),
                Thresholds {
                    consumers: Some(35_000),
                    any_sensitive: true,
                    any_sale: true,
                    ..Thresholds::default()
                },
            )
        },
        StateRules {
            appeal_days: None,
            sensitive: Sensitive::OptOut,
            assessments: false,
            rights: limited.clone(),
            ..va(
                "UT",
                "Utah",
                "Utah Consumer Privacy Act",
                "Utah Code §13-61-101 et seq.",
                date(2023, 12, 31),
                Thresholds {
                    revenue: Some(25_000_000),
                    ..thresholds(100_000, 25_000, 50.0)
                },
            )
        },
        StateRules {
            universal_opt_out: Some(date(2025, 1, 1)),
            ..va(
                "TX",
                "Texas",
                "Texas Data Privacy and Security Act",
                "Tex. Bus. & Com. Code §541.001 et seq.",
                date(2024, 7, 1),
                Thresholds {
                    consumers: Some(0),
                    ..Thresholds::default()
                },
            )
        },
        StateRules {
            appeal_days: Some(45),
            appeal_extension_days: 45,
            universal_opt_out: Some(date(2026, 1, 1)),
            minor_age: 16,
            rights: rights(&["list_third_parties"]),
            ..va(
                "OR",
                "Oregon",
                "Oregon Consumer Privacy Act",
                "ORS 646A.570 et seq.",
                date(2024, 7, 1),
                thresholds(100_000, 25_000, 25.0),
            )
        },
        StateRules {
            universal_opt_out: Some(date(2025, 1, 1)),
            minor_age: 18,
            ..va(
                "MT",
                "Montana",
                "Montana Consumer Data Privacy Act",
                "Mont. Code §30-14-2801 et seq.",
                date(2024, 10, 1),
                thresholds(25_000, 15_000, 25.0),
            )
        },
        StateRules {
            response_days: 90,
            sensitive: Sensitive::OptOut,
            assessments: false,
            rights: limited,
            ..va(
                "IA",
                "Iowa",
                "Iowa Consumer Data Protection Act",
                "Iowa Code ch. 715D",
                date(2025, 1, 1),
                thresholds(100_000, 25_000, 50.0),
            )
        },
        StateRules {
            universal_opt_out: Some(date(2026, 1, 1)),
            minor_age: 18,
            rights: rights(&["list_third_parties"]),
            ..va(
                "DE",
                "Delaware",
                "Delaware Personal Data Privacy Act",
                "6 Del. C. §12D-101 et seq.",
                date(2025, 1, 1),
                thresholds(35_000, 10_000, 20.0),
            )
        },
        StateRules {
            universal_opt_out: Some(date(2025, 1, 1)),
            ..va(
                "NE",
                "Nebraska",
                "Nebraska Data Privacy Act",
                "Neb. Rev. Stat. §87-1101 et seq.",
                date(2025, 1, 1),
                Thresholds {
                    consumers: Some(0),
                    ..Thresholds::default()
                },
            )
        },
        StateRules {
            universal_opt_out: Some(date(2025, 1, 1)),
            minor_age: 16,
            ..va(
                "NH",
                "New Hampshire",
                "New Hampshire Privacy Act",
                "RSA 507-H",
                date(2025, 1, 1),
                thresholds(35_000, 10_000, 25.0),
            )
        },
        StateRules {
            universal_opt_out: Some(date(2025, 7, 15)),
            minor_age: 17,
            ..va(
                "NJ",
                "New Jersey",
                "New Jersey Data Privacy Act",
                "N.J.S.A. 56:8-166.4 et seq.",
                date(2025, 1, 15),
                thresholds(100_000, 25_000, 0.0),
            )
        },
        va(
            "TN",
            "Tennessee",
            "Tennessee Information Protection Act",
            "Tenn. Code §47-18-3201 et seq.",
            date(2025, 7, 1),
            Thresholds {
                revenue: Some(25_000_000),
                ..thresholds(175_000, 25_000, 50.0)
            },
        ),
        StateRules {
            appeal_days: Some(45),
            appeal_extension_days: 60,
            universal_opt_out: Some(date(2025, 7, 31)),
            minor_age: 16,
            rights: rights(&["list_third_parties", "question_profiling"]),
            ..va(
                "MN",
                "Minnesota",
                "Minnesota Consumer Data Privacy Act",
                "Minn. Stat. §325M.10 et seq.",
                date(2025, 7, 31),
                thresholds(100_000, 25_000, 25.0),
            )
        },
        StateRules {
            sensitive: Sensitive::StrictlyNecessary,
            universal_opt_out: Some(date(2025, 10, 1)),
            minor_age: 18,
            minor_rule: MinorRule::Prohibited,
            rights: rights(&["list_third_parties"]),
            ..va(
                "MD",
                "Maryland",
                "Maryland Online Data Privacy Act",
                "Md. Code, Com. Law §14-4701 et seq.",
                date(2025, 10, 1),
                thresholds(35_000, 10_000, 20.0),
            )
        },
        va(
            "IN",
            "Indiana",
            "Indiana Consumer Data Protection Act",
            "Ind. Code §24-15",
            date(2026, 1, 1),
            thresholds(100_000, 25_000, 50.0),
        ),
        va(
            "KY",
            "Kentucky",
            "Kentucky Consumer Data Protection Act",
            "KRS 367.3611 et seq.",
            date(2026, 1, 1),
            thresholds(100_000, 25_000, 50.0),
        ),
        va(
            "RI",
            "Rhode Island",
            "Rhode Island Data Transparency and Privacy Protection Act",
            "R.I. Gen. Laws §6-48.1-1 et seq.",
            date(2026, 1, 1),
            thresholds(35_000, 10_000, 20.0),
        ),
    ]
}

/// Package config. Change it with `config.section_mut::<UsPrivacyConfig>()` in the app.
#[derive(Debug, Clone)]
pub struct UsPrivacyConfig {
    /// Default [`default_states`].
    pub states: Vec<StateRules>,
    /// Rules for consumers whose state is unknown: `None` combines every state in force
    /// ([`strictest`]), or a state code. Env `US_PRIVACY_UNKNOWN_STATE` (`strictest` or a code).
    pub unknown_state: Option<String>,
    /// Header with the visitor's two-letter state code, read only when the country header says
    /// US (Cloudflare's "Add visitor location headers" sends `cf-region-code`).
    pub state_header: String,
    pub country_header: String,
}

impl Default for UsPrivacyConfig {
    fn default() -> Self {
        Self {
            states: default_states(),
            unknown_state: None,
            state_header: "cf-region-code".into(),
            country_header: "cf-ipcountry".into(),
        }
    }
}

fn config() -> UsPrivacyConfig {
    laravel::config::config()
        .section::<UsPrivacyConfig>()
        .clone()
}

/// Every state law in the config.
#[must_use]
pub fn states() -> Vec<StateRules> {
    config().states
}

/// The law of a state (two-letter code), `None` when the state has none in the config.
#[must_use]
pub fn state(code: &str) -> Option<StateRules> {
    states()
        .into_iter()
        .find(|s| s.code.eq_ignore_ascii_case(code))
}

/// Laws in force on a date.
#[must_use]
pub fn in_force(on: Date) -> Vec<StateRules> {
    states().into_iter().filter(|s| s.in_force(on)).collect()
}

/// The strictest combination of the laws in force, `None` when none is.
#[must_use]
pub fn strictest(on: Date) -> Option<StateRules> {
    StateRules::strictest(&in_force(on))
}

/// The rules for a consumer: their state's law in force; for an unknown state (`None`), the
/// `unknown_state` fallback; `None` for a state without a law in force (nothing applies).
#[must_use]
pub fn rules_for(code: Option<&str>, on: Date) -> Option<StateRules> {
    match code {
        Some(code) => state(code).filter(|s| s.in_force(on)),
        None => match config().unknown_state {
            Some(fallback) => rules_for(Some(&fallback), on),
            None => strictest(on),
        },
    }
}

/// The visitor's two-letter state code, `None` when unknown or outside the US.
#[must_use]
pub fn state_from_request(request: &Request) -> Option<String> {
    let config = config();
    let country = request.header(&config.country_header)?;
    let region = request.header(&config.state_header)?;
    (country.eq_ignore_ascii_case("US")
        && region.len() == 2
        && region.chars().all(|c| c.is_ascii_alphabetic()))
    .then(|| region.to_ascii_uppercase())
}

/// The rules for the visitor of a request: none outside the US (country header set to another
/// country), the state's law when known, the `unknown_state` fallback otherwise.
#[must_use]
pub fn rules_for_request(request: &Request, on: Date) -> Option<StateRules> {
    let country = request.header(&config().country_header);
    if country.is_some_and(|c| {
        !c.is_empty()
            && !["US", "XX", "T1"]
                .iter()
                .any(|us| c.eq_ignore_ascii_case(us))
    }) {
        return None;
    }
    rules_for(state_from_request(request).as_deref(), on)
}

/// `us-privacy:states`: the state laws, their deadlines and rules, and with `--consumers`
/// which apply to you.
#[derive(clap::Parser)]
#[command(
    name = "us-privacy:states",
    about = "List the state privacy laws, their deadlines and rules, and which apply to you"
)]
pub struct StatesCommand {
    /// Consumers whose personal data you process a year, to check which laws apply.
    #[arg(long)]
    consumers: Option<u64>,
    /// Of those, consumers while you derive revenue from selling personal data.
    #[arg(long, default_value_t = 0)]
    consumers_selling: u64,
    /// % of gross revenue from selling personal data.
    #[arg(long, default_value_t = 0.0)]
    sale_share: f64,
    /// Annual gross revenue in USD.
    #[arg(long, default_value_t = 0)]
    revenue: u64,
    /// You process sensitive data.
    #[arg(long)]
    sensitive: bool,
    /// You sell personal data.
    #[arg(long)]
    sells: bool,
}

#[laravel::console::command]
impl StatesCommand {
    async fn handle(self) -> laravel::Result<()> {
        let today = laravel::time::today();
        let controller = self.consumers.map(|consumers| Controller {
            consumers,
            consumers_while_selling: self.consumers_selling,
            sale_revenue_share: self.sale_share,
            revenue: self.revenue,
            processes_sensitive: self.sensitive,
            sells: self.sells,
        });
        for s in states() {
            let appeals = s.appeal_days.map_or_else(
                || "-".to_owned(),
                |days| format!("{days}+{}", s.appeal_extension_days),
            );
            let applies = controller.as_ref().map_or(String::new(), |c| {
                format!(" | applies: {}", if s.applies(c) { "yes" } else { "no" })
            });
            println!(
                "{} {} | effective {}{} | response {}+{} | appeal {appeals} | sensitive {:?} | universal opt-out {} | assessments {}{applies}",
                s.code,
                s.law,
                s.effective,
                if s.in_force(today) { "" } else { " (not yet)" },
                s.response_days,
                s.extension_days,
                s.sensitive,
                s.universal_opt_out
                    .map_or_else(|| "-".to_owned(), |d| d.to_string()),
                if s.assessments { "yes" } else { "no" },
            );
        }
        Ok(())
    }
}

/// The privacy engine's provider, with the hash key from `US_PRIVACY_HASH_KEY` (then
/// `PRIVACY_HASH_KEY`, then `APP_KEY`), the state rules and `us-privacy:states`. Register it
/// instead of `PrivacyServiceProvider`.
#[derive(Debug, Clone, Default)]
pub struct UsPrivacyServiceProvider {
    privacy: privacy::PrivacyServiceProvider,
}

impl UsPrivacyServiceProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn model(mut self, model: ModelSpec) -> Self {
        self.privacy = self.privacy.model(model);
        self
    }

    /// A consent purpose, as on `PrivacyServiceProvider`.
    #[must_use]
    pub fn purpose(mut self, name: impl Into<String>, purpose: privacy::Purpose) -> Self {
        self.privacy = self.privacy.purpose(name, purpose);
        self
    }
}

impl ServiceProvider for UsPrivacyServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        self.privacy.config(config, env);
        if let Some(key) = env
            .get::<String>("US_PRIVACY_HASH_KEY")
            .filter(|key| !key.is_empty())
        {
            let mut privacy = config.section::<privacy::PrivacyConfig>().clone();
            privacy.hash_key = key;
            config.set(privacy);
        }
        config.set(UsPrivacyConfig {
            unknown_state: env
                .get::<String>("US_PRIVACY_UNKNOWN_STATE")
                .filter(|code| !code.is_empty() && code != "strictest"),
            ..UsPrivacyConfig::default()
        });
    }

    fn register(&self, app: &mut Registrar) {
        self.privacy.register(app);
        app.commands().add::<StatesCommand>();
    }
}
