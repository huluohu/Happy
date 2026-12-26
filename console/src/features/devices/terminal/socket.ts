/**
 * The socket side of a session: the one-use ticket rides as the first
 * binary frame, output arrives as frames, input and resize leave as frames.
 * Nothing reconnects; a closed socket is a closed session.
 */

const PROTOCOL = "happy-terminal.v1";
const FRAME_MAX = 4097;

export interface TerminalSink {
  write(bytes: Uint8Array): void;
  dispose(): void;
}

const ticketFrame = (token: string): Uint8Array => {
  const frame = new Uint8Array(65);
  frame[0] = 2;
  frame.set(new TextEncoder().encode(token), 1);
  return frame;
};

const inputFrame = (value: string): Uint8Array | null => {
  const bytes = new TextEncoder().encode(value);
  if (bytes.length < 1 || bytes.length > FRAME_MAX - 1) return null;
  const frame = new Uint8Array(bytes.length + 1);
  frame.set(bytes, 1);
  return frame;
};

const resizeFrame = (rows: number, cols: number): Uint8Array | null => {
  if (!Number.isInteger(rows) || rows < 2 || rows > 300) return null;
  if (!Number.isInteger(cols) || cols < 2 || cols > 500) return null;
  const frame = new Uint8Array(5);
  frame[0] = 1;
  new DataView(frame.buffer).setUint16(1, rows);
  new DataView(frame.buffer).setUint16(3, cols);
  return frame;
};

export class TerminalConnection {
  private socket: WebSocket | null = null;
  private active = true;
  private readonly ticket: string;
  private readonly opener: ReturnType<typeof setTimeout>;

  constructor(
    origin: string,
    ticket: string,
    private readonly sink: TerminalSink,
    private readonly ready: () => void,
    private readonly ended: () => void,
  ) {
    const url = new URL(origin);
    if (url.protocol !== "https:") throw new Error("terminal_transport_denied");
    if (!/^[0-9a-f]{64}$/.test(ticket))
      throw new Error("terminal_ticket_invalid");
    this.ticket = ticket;
    // A socket that does not open in three seconds never will.
    this.opener = setTimeout(() => this.close(), 3_000);
    try {
      const socket = new WebSocket(
        `wss://${url.host}/api/terminal/connect`,
        PROTOCOL,
      );
      this.socket = socket;
      socket.binaryType = "arraybuffer";
      socket.onopen = () => {
        clearTimeout(this.opener);
        if (!this.active) return this.close();
        try {
          socket.send(ticketFrame(this.ticket));
          this.ready();
        } catch {
          this.close();
        }
      };
      socket.onmessage = (event: MessageEvent) => {
        if (!this.active) return this.close();
        const data = event.data;
        if (!(data instanceof ArrayBuffer)) return this.close();
        if (data.byteLength < 2 || data.byteLength > FRAME_MAX)
          return this.close();
        const frame = new Uint8Array(data);
        if (frame[0] !== 0) return this.close();
        this.sink.write(frame.subarray(1));
      };
      socket.onclose = () => this.close();
      socket.onerror = () => this.close();
    } catch {
      clearTimeout(this.opener);
      throw new Error("terminal_transport_denied");
    }
  }

  private send(frame: Uint8Array | null): boolean {
    if (!frame || !this.active || this.socket?.readyState !== 1) {
      this.close();
      return false;
    }
    try {
      this.socket.send(frame);
      return true;
    } catch {
      this.close();
      return false;
    }
  }

  /** Keys the reader pressed; dropped when the socket is not able to take them. */
  input(value: string): boolean {
    return this.send(inputFrame(value));
  }

  resize(rows: number, cols: number): boolean {
    return this.send(resizeFrame(rows, cols));
  }

  close(): void {
    if (!this.active) return;
    this.active = false;
    clearTimeout(this.opener);
    const socket = this.socket;
    this.socket = null;
    if (socket) {
      socket.onopen = null;
      socket.onmessage = null;
      socket.onclose = null;
      socket.onerror = null;
      socket.close();
    }
    this.sink.dispose();
    this.ended();
  }
}
