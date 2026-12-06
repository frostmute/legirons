use crate::events::{Event, EventSink, RunKillSource};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

pub(crate) struct AuthorizationState {
    pub active: bool,
    pub token: Option<String>,
    close_hooks: Vec<Box<dyn FnOnce() + Send>>,
}

impl AuthorizationState {
    fn close(&mut self) {
        self.active = false;
        self.token = None;
        for hook in self.close_hooks.drain(..) {
            hook();
        }
    }
}

#[derive(Clone)]
pub struct AuthorizationGate {
    inner: Arc<Mutex<AuthorizationState>>,
}

impl AuthorizationGate {
    pub fn new(token: String) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AuthorizationState {
                active: true,
                token: Some(token),
                close_hooks: Vec::new(),
            })),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, AuthorizationState> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn close(&self) {
        self.lock().close();
    }

    pub(crate) fn on_close(&self, hook: Box<dyn FnOnce() + Send>) -> bool {
        let mut state = self.lock();
        if !state.active {
            return false;
        }
        state.close_hooks.push(hook);
        true
    }

    pub fn is_active(&self) -> bool {
        self.lock().active
    }
}

struct RunControlInner {
    events: Arc<dyn EventSink>,
    authorization: Mutex<Option<AuthorizationGate>>,
    kill_requested: AtomicBool,
    kill_serial: Mutex<()>,
}

#[derive(Clone)]
pub struct RunControl {
    inner: Arc<RunControlInner>,
}

impl RunControl {
    pub fn new(events: Arc<dyn EventSink>) -> Self {
        Self {
            inner: Arc::new(RunControlInner {
                events,
                authorization: Mutex::new(None),
                kill_requested: AtomicBool::new(false),
                kill_serial: Mutex::new(()),
            }),
        }
    }

    pub fn attach_authorization(&self, gate: AuthorizationGate) -> std::io::Result<()> {
        let _serial = self
            .inner
            .kill_serial
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.inner.kill_requested.load(Ordering::Acquire) {
            gate.close();
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "run Kill is already requested",
            ));
        }
        let mut attached = self
            .inner
            .authorization
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if attached.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "run authorization gate is already attached",
            ));
        }
        *attached = Some(gate);
        Ok(())
    }

    pub fn close_authorization(&self) {
        if let Some(gate) = self
            .inner
            .authorization
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            gate.close();
        }
    }

    pub fn request_kill(
        &self,
        source: RunKillSource,
        approval_id: Option<String>,
    ) -> std::io::Result<bool> {
        let _serial = self
            .inner
            .kill_serial
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.inner.kill_requested.load(Ordering::Acquire) {
            return Ok(false);
        }
        let authorization = self
            .inner
            .authorization
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let mut gate = authorization.as_ref().map(AuthorizationGate::lock);
        let audit = self.inner.events.emit(Event::RunKillRequested {
            source,
            approval_id,
        });
        if let Some(gate) = gate.as_mut() {
            gate.close();
        }
        self.inner.kill_requested.store(true, Ordering::Release);
        audit.map(|()| true)
    }

    pub fn kill_requested(&self) -> bool {
        self.inner.kill_requested.load(Ordering::Acquire)
    }
}
