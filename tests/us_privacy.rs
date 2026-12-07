use laravel::axum::body::Body;
use laravel::axum::http;
use laravel::config::Env;
use laravel::http::Request;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel::time::civil::date;
use laravel_rust_us_privacy::{
    Controller, Field, MinorRule, ModelSpec, Sensitive, SensitiveType, StateRules, UsField,
    UsPrivacyServiceProvider, default_states, in_force, privacy, rules_for, rules_for_request,
    state, state_from_request, strictest,
};

fn app(unknown: &'static str) -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("US_PRIVACY_HASH_KEY", "us-secret"),
            ("US_PRIVACY_UNKNOWN_STATE", unknown),
        ]))
        .with_providers(|providers| {
            providers.add(
                UsPrivacyServiceProvider::new().model(
                    ModelSpec::new("Customer", "customers")
                        .field(Field::new("email").purpose("billing").sold())
                        .field(
                            Field::new("location")
                                .sensitive_type(SensitiveType::PreciseGeolocation)
                                .targeted_advertising(),
                        ),
                ),
            );
        })
        .create()
}

fn request(headers: &[(&str, &str)]) -> Request {
    let mut builder = http::Request::builder().uri("/");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    Request::from_http(builder.body(Body::empty()).unwrap())
}

fn rules(code: &str) -> StateRules {
    default_states()
        .into_iter()
        .find(|s| s.code == code)
        .unwrap()
}

#[test]
fn thresholds_and_deadlines() {
    let va = rules("VA");
    assert!(va.applies(&Controller {
        consumers: 100_000,
        ..Controller::default()
    }));
    assert!(!va.applies(&Controller {
        consumers: 30_000,
        consumers_while_selling: 30_000,
        sale_revenue_share: 10.0,
        ..Controller::default()
    }));
    assert!(
        rules("CO").applies(&Controller {
            consumers_while_selling: 30_000,
            sale_revenue_share: 0.5,
            ..Controller::default()
        }),
        "any revenue from sale"
    );
    assert!(rules("CT").applies(&Controller {
        sells: true,
        ..Controller::default()
    }));
    assert!(rules("TX").applies(&Controller::default()), "no count");
    assert!(
        !rules("UT").applies(&Controller {
            consumers: 500_000,
            revenue: 10_000_000,
            ..Controller::default()
        }),
        "revenue threshold"
    );

    let received: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    assert_eq!(
        va.request_deadline(received, true).unwrap().to_string(),
        "2026-04-01T00:00:00Z"
    );
    assert_eq!(rules("UT").appeal_deadline(received, false).unwrap(), None);
    assert!(!rules("IA").sensitive_needs_consent());
    assert!(rules("CO").requires_universal_opt_out(date(2024, 7, 1)));
    assert!(!va.requires_universal_opt_out(date(2026, 1, 1)));

    let all = StateRules::strictest(&default_states()).unwrap();
    assert_eq!(all.response_days, 45);
    assert_eq!(all.appeal_days, Some(45));
    assert_eq!(all.sensitive, Sensitive::StrictlyNecessary);
    assert_eq!(all.minor_age, 18);
    assert_eq!(all.minor_rule, MinorRule::Prohibited);
    assert_eq!(all.universal_opt_out, Some(date(2024, 7, 1)));
    assert!(all.has_right("question_profiling"));
    assert!(StateRules::strictest(&[]).is_none());
}

#[tokio::test]
async fn states_from_config_and_requests() {
    app("strictest")
        .scope(async || {
            let rows = privacy::inventory();
            assert_eq!(rows[0]["sold"], "true");
            assert_eq!(rows[1]["category"], "sensitive");
            assert_eq!(rows[1]["sensitive_type"], "precise_geolocation");
            assert_eq!(
                laravel::config::config()
                    .section::<privacy::PrivacyConfig>()
                    .hash_key,
                "us-secret"
            );

            let on = date(2025, 1, 1);
            assert_eq!(in_force(on).len(), 11, "New Jersey starts on January 15");
            assert_eq!(state("va").unwrap().name, "Virginia");
            assert!(rules_for(Some("IN"), on).is_none(), "not yet in force");
            assert!(rules_for(Some("CA"), on).is_none(), "no state law here");
            assert_eq!(rules_for(None, on), strictest(on));

            let visitor = request(&[("cf-ipcountry", "US"), ("cf-region-code", "co")]);
            assert_eq!(state_from_request(&visitor).as_deref(), Some("CO"));
            assert_eq!(rules_for_request(&visitor, on).unwrap().code, "CO");
            let abroad = request(&[("cf-ipcountry", "BR"), ("cf-region-code", "SP")]);
            assert!(rules_for_request(&abroad, on).is_none());
            let unknown = request(&[("cf-ipcountry", "XX")]);
            assert_eq!(rules_for_request(&unknown, on).unwrap().code, "US");
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn unknown_state_falls_back_to_a_state() {
    app("VA")
        .scope(async || {
            assert_eq!(rules_for(None, date(2025, 1, 1)).unwrap().code, "VA");
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}
