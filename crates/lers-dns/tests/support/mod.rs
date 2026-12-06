//! Helpers shared by the tests of the cloud DNS providers, which talk to a scripted transport
//! instead of the network.

use std::collections::VecDeque;
use std::error::Error;
use std::future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use http::{HeaderMap, Method, Request, Response, StatusCode};
use lers_http::{HttpError, HttpTransport};
use lers_proto::{Dns01TxtValue, Fqdn};

pub(crate) mod contract;

/// Result of a test function.
pub(crate) type TestResult = Result<(), Box<dyn Error>>;

/// The record name of the challenges for `example.com` and `*.example.com`.
pub(crate) fn challenge_name() -> Result<Fqdn, Box<dyn Error>> {
    Ok(Fqdn::try_new("_acme-challenge.example.com")?)
}

/// Two TXT values that can share one record name, as the apex and the wildcard do.
pub(crate) fn values() -> (Dns01TxtValue, Dns01TxtValue) {
    (
        Dns01TxtValue::from_digest(&[1; 32]),
        Dns01TxtValue::from_digest(&[2; 32]),
    )
}

/// A request that the transport received. Its method and URI are those of the script.
#[derive(Clone, Debug)]
pub(crate) struct Recorded {
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
}

/// How the transport answers one request.
#[derive(Debug)]
enum Reply {
    Response(StatusCode, Vec<u8>),
    /// The connection breaks before a response arrives.
    Fail,
}

/// One scripted step: the request the transport expects, and its answer.
#[derive(Debug)]
struct Step {
    method: Method,
    uri: String,
    reply: Reply,
}

#[derive(Debug, Default)]
struct Script {
    steps: VecDeque<Step>,
    recorded: Vec<Recorded>,
}

/// Transport that expects a scripted sequence of requests, answers them in order and records
/// them. A request that the script does not expect fails the test.
///
/// Clones share the same script, so the test keeps one clone for its assertions.
#[derive(Clone, Debug, Default)]
pub(crate) struct ScriptedTransport {
    script: Arc<Mutex<Script>>,
}

impl ScriptedTransport {
    fn script(&self) -> MutexGuard<'_, Script> {
        self.script.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, method: Method, uri: &str, reply: Reply) -> &Self {
        self.script().steps.push_back(Step {
            method,
            uri: uri.to_owned(),
            reply,
        });
        self
    }

    /// Answers the next request, which must be `method uri`, with `status` and `body`.
    pub(crate) fn expect(
        &self,
        method: Method,
        uri: &str,
        status: StatusCode,
        body: impl Into<Vec<u8>>,
    ) -> &Self {
        self.push(method, uri, Reply::Response(status, body.into()))
    }

    /// Fails the next request, which must be `method uri`, as if the connection broke.
    pub(crate) fn fail(&self, method: Method, uri: &str) -> &Self {
        self.push(method, uri, Reply::Fail)
    }

    /// The requests received so far.
    pub(crate) fn recorded(&self) -> Vec<Recorded> {
        self.script().recorded.clone()
    }

    /// The number of scripted requests that have not arrived.
    pub(crate) fn remaining(&self) -> usize {
        self.script().steps.len()
    }

    fn answer(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, HttpError> {
        let (parts, body) = request.into_parts();
        let uri = parts.uri.to_string();
        let mut script = self.script();
        script.recorded.push(Recorded {
            headers: parts.headers,
            body,
        });
        let step = script.steps.pop_front();
        // Release the lock first: a failed assertion poisons it.
        drop(script);
        let Some(step) = step else {
            panic!("unexpected request: {} {uri}", parts.method);
        };
        assert_eq!(
            (&parts.method, uri.as_str()),
            (&step.method, step.uri.as_str()),
            "the request differs from the script"
        );
        match step.reply {
            Reply::Response(status, body) => {
                let mut response = Response::new(body);
                *response.status_mut() = status;
                Ok(response)
            }
            Reply::Fail => Err(HttpError::Transport("connection reset by peer".into())),
        }
    }
}

impl HttpTransport for ScriptedTransport {
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> impl Future<Output = Result<Response<Vec<u8>>, HttpError>> + Send {
        future::ready(self.answer(request))
    }
}

/// Every error in the chain of `error`, joined, so that a test can check what a user would see.
pub(crate) fn error_chain(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}
