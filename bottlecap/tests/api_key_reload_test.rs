// Copyright 2023-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0
// Integration tests are exempt from the production lint policy in Cargo.toml.
#![allow(
    unreachable_pub,
    clippy::pedantic,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used
)]

//! A rotated API key (`DD_API_KEY_SECRET_RELOAD_INTERVAL`) reaches every flusher.
//!
//! The `ApiKeyFactory` re-resolves the key once the reload interval has elapsed. A flusher that
//! resolves the key once and keeps it keeps sending the old key, which the intake rejects with
//! `403` after the old key is revoked. Each test flushes, rotates the key, waits out the reload
//! interval, flushes again, and checks the `DD-API-KEY` the intake received.

mod fixtures;
#[path = "common/harness.rs"]
mod harness;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bottlecap::LAMBDA_RUNTIME_SLUG;
use bottlecap::config::Config;
use bottlecap::tags::provider::Provider;
use bottlecap::traces::proxy_aggregator::{Aggregator as ProxyAggregator, ProxyRequest};
use bottlecap::traces::proxy_flusher::Flusher as ProxyFlusher;
use datadog_fips::reqwest_adapter::create_reqwest_client_builder;
use dogstatsd::aggregator::AggregatorService;
use dogstatsd::api_key::ApiKeyFactory;
use dogstatsd::constants::CONTEXTS;
use dogstatsd::datadog::{
    DdDdUrl, MetricsIntakeUrlPrefix, MetricsIntakeUrlPrefixOverride, RetryStrategy,
};
use dogstatsd::flusher::{Flusher as MetricsFlusher, FlusherConfig as MetricsFlusherConfig};
use dogstatsd::metric::{SortedTags, parse};
use harness::prelude::*;
use tokio::sync::Mutex as AsyncMutex;

const OLD_KEY: &str = "0000000000000000000000000000000a";
const NEW_KEY: &str = "0000000000000000000000000000000b";

/// How soon the factory may re-resolve the key.
const RELOAD_INTERVAL: Duration = ms(100);

/// A factory whose resolver returns whatever the returned handle currently holds, standing in for
/// a Secrets Manager secret that gets rotated.
fn rotating_key_factory() -> (Arc<ApiKeyFactory>, Arc<Mutex<String>>) {
    let secret = Arc::new(Mutex::new(OLD_KEY.to_string()));
    let resolver_secret = Arc::clone(&secret);
    let factory = ApiKeyFactory::new_from_resolver(
        Arc::new(move || {
            let key = resolver_secret.lock().unwrap().clone();
            Box::pin(async move { Some(key) })
        }),
        Some(RELOAD_INTERVAL),
    );
    (Arc::new(factory), secret)
}

/// Rotate the secret and wait until the reload interval has elapsed. The reload is lazy and
/// time-based: no event signals that the interval passed, so the test has to wait it out.
async fn rotate(secret: &Mutex<String>) {
    *secret.lock().unwrap() = NEW_KEY.to_string();
    tokio::time::sleep(RELOAD_INTERVAL + ms(150)).await;
}

fn api_keys(requests: &[IntakeRequest]) -> Vec<Option<&str>> {
    requests.iter().map(IntakeRequest::api_key).collect()
}

#[tokio::test]
async fn proxy_flusher_sends_the_rotated_api_key() {
    let intake = FaultIntake::start(FaultMode::Ok).await;
    let config = Arc::new(Config {
        api_key: OLD_KEY.to_string(),
        site: "datadoghq.com".to_string(),
        ..Config::default()
    });
    let tags = Arc::new(Provider::new(
        Arc::clone(&config),
        LAMBDA_RUNTIME_SLUG.to_string(),
        &HashMap::from([(
            "function_arn".to_string(),
            "arn:aws:lambda:us-east-1:123456789012:function:test".to_string(),
        )]),
    ));
    let aggregator = Arc::new(AsyncMutex::new(ProxyAggregator::default()));
    // Test-only client towards a local intake; the FIPS adapter is what production uses.
    let client = create_reqwest_client_builder()
        .expect("client builder")
        .no_proxy()
        .build()
        .expect("client");
    let (api_key_factory, secret) = rotating_key_factory();
    let flusher = ProxyFlusher::new(
        api_key_factory,
        Arc::clone(&aggregator),
        tags,
        Arc::clone(&config),
        client,
    );

    let queue = |flag: &str| {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        ProxyRequest {
            headers,
            body: format!(r#"{{"exposures":[{{"flag":{{"key":"{flag}"}}}}]}}"#).into(),
            target_url: format!("{}/api/v2/exposures", intake.url()),
        }
    };

    aggregator.lock().await.add(queue("before-rotation"));
    assert!(flusher.flush(None).await.is_none(), "{}", intake.summary());

    rotate(&secret).await;

    aggregator.lock().await.add(queue("after-rotation"));
    assert!(flusher.flush(None).await.is_none(), "{}", intake.summary());

    let sent = intake.requests_to("/api/v2/exposures");
    assert_eq!(
        api_keys(&sent),
        vec![Some(OLD_KEY), Some(NEW_KEY)],
        "{}",
        intake.summary()
    );
    assert!(sent[0].body_text().unwrap().contains("before-rotation"));
    assert!(sent[1].body_text().unwrap().contains("after-rotation"));
}

#[tokio::test]
#[ignore = "SLES-3119: the metrics flusher keeps the first API key; fixed once the dogstatsd rev includes the per-flush key lookup"]
async fn metrics_flusher_sends_the_rotated_api_key() {
    let intake = FaultIntake::start(FaultMode::Ok).await;
    let (aggr_service, aggr_handle) =
        AggregatorService::new(SortedTags::parse("env:test").unwrap(), CONTEXTS)
            .expect("aggregator service");
    tokio::spawn(aggr_service.run());

    let (api_key_factory, secret) = rotating_key_factory();
    let url_override = MetricsIntakeUrlPrefixOverride::maybe_new(
        None,
        Some(DdDdUrl::new(intake.url()).expect("intake url")),
    );
    let flusher = MetricsFlusher::new(MetricsFlusherConfig {
        api_key_factory,
        aggregator_handle: aggr_handle.clone(),
        metrics_intake_url_prefix: MetricsIntakeUrlPrefix::new(None, url_override)
            .expect("metrics intake url"),
        client: create_reqwest_client_builder()
            .expect("client builder")
            .no_proxy()
            .build()
            .expect("client"),
        retry_strategy: RetryStrategy::Immediate(1),
        compression_level: 6,
    });

    aggr_handle
        .insert_batch(vec![parse("rotation.before:1|c").unwrap()])
        .unwrap();
    assert!(flusher.flush().await.is_none(), "{}", intake.summary());

    rotate(&secret).await;

    aggr_handle
        .insert_batch(vec![parse("rotation.after:1|c").unwrap()])
        .unwrap();
    assert!(flusher.flush().await.is_none(), "{}", intake.summary());

    let sent = intake.requests_to("/api/v2/series");
    assert_eq!(
        api_keys(&sent),
        vec![Some(OLD_KEY), Some(NEW_KEY)],
        "{}",
        intake.summary()
    );
    assert!(sent[0].body_text().unwrap().contains("rotation.before"));
    assert!(sent[1].body_text().unwrap().contains("rotation.after"));
}
