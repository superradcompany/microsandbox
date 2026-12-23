// Wire protocol message type constants for `agentd` control frames.

export const MSG_CORE_BOOTSTRAP = "core.bootstrap";
export const MSG_CORE_INIT_RESOLVED = "core.init.resolved";
export const MSG_CORE_INIT_ACK = "core.init.ack";
export const MSG_CORE_ERROR = "core.error";
export const MSG_CORE_READY = "core.ready";
export const MSG_CORE_SHUTDOWN = "core.shutdown";

export const MSG_CORE_EXEC_REQUEST = "core.exec.request";
export const MSG_CORE_EXEC_STARTED = "core.exec.started";
export const MSG_CORE_EXEC_STDOUT = "core.exec.stdout";
export const MSG_CORE_EXEC_STDERR = "core.exec.stderr";
export const MSG_CORE_EXEC_STDIN = "core.exec.stdin";
export const MSG_CORE_EXEC_EXITED = "core.exec.exited";
export const MSG_CORE_EXEC_FAILED = "core.exec.failed";
export const MSG_CORE_EXEC_SIGNAL = "core.exec.signal";
export const MSG_CORE_EXEC_RESIZE = "core.exec.resize";

export const MSG_CORE_FS_REQUEST = "core.fs.request";
export const MSG_CORE_FS_DATA = "core.fs.data";
export const MSG_CORE_FS_RESPONSE = "core.fs.response";
