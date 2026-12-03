//! Small in-memory task registry for operations the WebUI waits on (e.g. probe.batch).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct Task {
    pub id: String,
    pub kind: String,
    pub state: String,
    pub progress: u8,
    pub label: String,
    pub error: Option<String>,
    pub result: Value,
    pub created: u64,
    pub updated: u64,
}

impl Task {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "state": self.state,
            "progress": self.progress,
            "label": self.label,
            "error": self.error,
            "result": self.result,
            "createdAt": self.created,
            "updatedAt": self.updated,
        })
    }
}

pub struct TaskRegistry {
    tasks: RwLock<HashMap<String, Task>>,
    next: AtomicU64,
}

impl Default for TaskRegistry {
    fn default() -> Self {
        Self {
            tasks: RwLock::new(HashMap::new()),
            next: AtomicU64::new(1),
        }
    }
}

impl TaskRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(&self, kind: &str, label: &str) -> Task {
        let now = unix_now();
        let id = format!("task-{}-{}", now, self.next.fetch_add(1, Ordering::Relaxed));
        let task = Task {
            id: id.clone(),
            kind: kind.to_string(),
            state: "running".into(),
            progress: 0,
            label: label.to_string(),
            error: None,
            result: json!({}),
            created: now,
            updated: now,
        };
        self.tasks.write().insert(id, task.clone());
        task
    }

    pub fn set_progress(&self, id: &str, progress: u8) {
        if let Some(task) = self.tasks.write().get_mut(id) {
            task.progress = progress.min(100);
            task.updated = unix_now();
        }
    }

    pub fn finish(&self, id: &str, result: Value) {
        if let Some(task) = self.tasks.write().get_mut(id) {
            task.state = "done".into();
            task.progress = 100;
            task.result = result;
            task.updated = unix_now();
        }
    }

    pub fn fail(&self, id: &str, error: impl Into<String>) {
        if let Some(task) = self.tasks.write().get_mut(id) {
            task.state = "failed".into();
            task.error = Some(error.into());
            task.updated = unix_now();
        }
    }

    pub fn get(&self, id: &str) -> Option<Task> {
        self.tasks.read().get(id).cloned()
    }

    pub fn list(&self) -> Vec<Task> {
        let mut tasks: Vec<Task> = self.tasks.read().values().cloned().collect();
        tasks.sort_by_key(|t| t.created);
        tasks.reverse();
        tasks.truncate(50);
        tasks
    }

    /// Trim finished tasks so the registry cannot grow without bound.
    pub fn prune(&self) {
        let now = unix_now();
        self.tasks
            .write()
            .retain(|_, t| t.state == "running" || now.saturating_sub(t.updated) < 3600);
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}
