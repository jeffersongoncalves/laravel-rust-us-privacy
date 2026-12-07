![Laravel Rust US Privacy](banners/laravel-rust-us-privacy.png)

# Laravel Rust US Privacy

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-us-privacy?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-us-privacy/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-us-privacy/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-us-privacy/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-us-privacy?style=flat-square)](LICENSE.md)

US state privacy laws core for [Laravel for Rust](https://laravel.com/rust), on the [laravel-rust-privacy](https://github.com/jeffersongoncalves/laravel-rust-privacy) engine. It covers Virginia, Colorado, Connecticut, Utah, Texas, Oregon, Montana, Iowa, Delaware, Nebraska, New Hampshire, New Jersey, Tennessee, Minnesota, Maryland, Indiana, Kentucky and Rhode Island:

- personal and sensitive data, the kind of sensitive data, and whether a column is sold or used for targeted advertising or profiling, typed on each column;
- the rules of each state law: who it covers, request and appeal deadlines, sensitive data (opt-in, opt-out or strictly necessary), universal opt-out (Global Privacy Control), assessments, minors, rights;
- the strictest combination of the laws in force, for consumers whose state you don't know;
- the visitor's state from the request headers.

California has its own suite: [laravel-rust-ccpa](https://github.com/jeffersongoncalves/laravel-rust-ccpa).

Rust port of [jeffersongoncalves/laravel-us-privacy](https://github.com/jeffersongoncalves/laravel-us-privacy).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.
>
> The state rules were compiled in November 2026 from the statutes and attorney general guidance. Laws change: verify with counsel and override what you need. This crate gives you tooling. It does not make you compliant on its own.

## Installation

```toml
[dependencies]
laravel-rust-us-privacy = { git = "https://github.com/jeffersongoncalves/laravel-rust-us-privacy" }
```

```rust
use laravel_rust_us_privacy::{Field, ModelSpec, SensitiveType, UsField, UsPrivacyServiceProvider};

providers.add(
    UsPrivacyServiceProvider::new().model(
        ModelSpec::new("Customer", "customers")
            .field(Field::new("email").purpose("billing").sold())
            .field(
                Field::new("location")
                    .sensitive_type(SensitiveType::PreciseGeolocation) // also makes it sensitive
                    .targeted_advertising(),
            ),
    ),
);
```

Register it instead of `PrivacyServiceProvider`: inventory, export, anonymization, retention, the audit log, the consent ledger and k-anonymity are the engine's (`laravel_rust_us_privacy::privacy`). It also registers `us-privacy:states`.

| Env | Default | |
|---|---|---|
| `US_PRIVACY_HASH_KEY` | `PRIVACY_HASH_KEY`, then `APP_KEY` | Key for the `hash` anonymize strategy |
| `US_PRIVACY_UNKNOWN_STATE` | `strictest` | Rules for consumers whose state is unknown: `strictest` or a state code |

The state list and the headers (`cf-region-code`, `cf-ipcountry`: Cloudflare's "Add visitor location headers") live in `UsPrivacyConfig` (`config.section_mut::<UsPrivacyConfig>()`); `default_states()` gives the compiled list.

## Usage

```rust
use laravel::time::civil::date;
use laravel_rust_us_privacy::{self as us, Controller};

let today = laravel::time::today();
let co = us::state("CO").unwrap();
co.in_force(today);
co.applies(&Controller { consumers: 120_000, ..Controller::default() }); // covered?
co.request_deadline(received, false)?;        // 45 days, + 45 with the extension
co.appeal_deadline(received, false)?;         // Some(...): 45 days in Colorado
co.requires_universal_opt_out(today);         // honor Global Privacy Control
co.sensitive_needs_consent();                 // opt-in or strictly necessary
co.has_right("opt_out_profiling");

us::in_force(today);                          // laws in force
us::strictest(today);                         // shortest deadlines, consent, every right
us::rules_for(Some("TX"), today);             // None for a state without a law in force
us::rules_for(None, today);                   // unknown state: strictest (or US_PRIVACY_UNKNOWN_STATE)

us::state_from_request(&request);             // Some("CO") when the country header says US
us::rules_for_request(&request, today);       // None outside the US
```

```bash
your-app us-privacy:states                                       # every law, deadlines and rules
your-app us-privacy:states --consumers=120000 --sells --sensitive  # plus which apply to you
```

## Errors

Deadlines return `laravel::Result` (date overflow). Differences from the PHP package: no `resolveStateUsing` closure (compute the code yourself and call `rules_for`), the state rules are set in code instead of a config file, and `StateRules::strictest` returns `None` without states instead of throwing.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
