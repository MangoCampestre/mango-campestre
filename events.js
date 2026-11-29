// Real-time Event Broadcaster using Server-Sent Events (SSE)
class EventBroadcaster {
  constructor() {
    this.clients = new Set();
  }

  addClient(res) {
    this.clients.add(res);
    res.on('close', () => {
      this.clients.delete(res);
    });
  }

  broadcast(eventType, payload) {
    const message = `event: ${eventType}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.clients) {
      try {
        client.write(message);
      } catch (err) {
        this.clients.delete(client);
      }
    }
  }

  getConnectedCount() {
    return this.clients.size;
  }
}

const broadcaster = new EventBroadcaster();

module.exports = { broadcaster };
