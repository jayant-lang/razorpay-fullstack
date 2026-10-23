/**
 * AegisRisk AI - RingHunter: Abuse-Ring Sentinel & Graph Intelligence
 * Discovers coordinated fraud syndicates and identity-linkage clusters across merchants,
 * computing graph community metrics and syndicate risk multipliers.
 */

class RingHunterEngine {
  constructor() {
    this.nodes = new Map(); // id -> { id, label, type, risk_score, cluster_id, metadata }
    this.edges = []; // array of { source, target, relation, weight, cluster_id }
    this.clusters = new Map(); // cluster_id -> { id, name, type, member_count, threat_level, total_attempted_loss }
  }

  /**
   * Add or update a graph node
   */
  addNode(node) {
    if (!this.nodes.has(node.id)) {
      this.nodes.set(node.id, {
        id: node.id,
        label: node.label || node.id,
        type: node.type || 'entity',
        risk_score: node.risk_score || 50.0,
        cluster_id: node.cluster_id || 'unassigned',
        metadata: node.metadata || {}
      });
    } else {
      const existing = this.nodes.get(node.id);
      existing.risk_score = Math.max(existing.risk_score, node.risk_score || 0);
      if (node.cluster_id) existing.cluster_id = node.cluster_id;
    }
  }

  /**
   * Add a relationship edge
   */
  addEdge(edge) {
    this.edges.push({
      id: `edge_${this.edges.length + 1}`,
      source: edge.source,
      target: edge.target,
      relation: edge.relation,
      weight: edge.weight || 1.0,
      cluster_id: edge.cluster_id || 'unassigned'
    });
  }

  /**
   * Ingests a new transaction into the identity graph
   */
  ingestTransaction(txn) {
    const devFpSafe = txn.device_fingerprint || 'unknown_device';
    const devId = `dev_${devFpSafe}`;
    const ipId = `ip_${txn.ip_address || '127.0.0.1'}`;
    const vpaId = txn.upi_vpa ? `vpa_${txn.upi_vpa}` : null;
    const phoneId = `phone_${txn.customer_phone || 'unknown_phone'}`;

    // Add nodes
    this.addNode({ id: devId, label: `Device: ${devFpSafe.substring(0, 8)}...`, type: 'device', risk_score: txn.risk_score || 50.0 });
    this.addNode({ id: ipId, label: `IP: ${txn.ip_address}`, type: 'ip', risk_score: txn.risk_score });
    this.addNode({ id: phoneId, label: `Phone: ${txn.customer_phone}`, type: 'phone', risk_score: txn.risk_score });

    this.addEdge({ source: phoneId, target: devId, relation: 'USED_DEVICE', weight: 1.0 });
    this.addEdge({ source: devId, target: ipId, relation: 'CONNECTED_FROM_IP', weight: 1.0 });

    if (vpaId) {
      this.addNode({ id: vpaId, label: `VPA: ${txn.upi_vpa}`, type: 'vpa', risk_score: txn.risk_score });
      this.addEdge({ source: phoneId, target: vpaId, relation: 'LINKED_VPA', weight: 1.5 });
    }
  }

  /**
   * Runs connected component clustering to isolate abuse syndicates
   */
  detectSyndicates() {
    const adj = new Map();
    for (const node of this.nodes.values()) {
      adj.set(node.id, []);
    }
    for (const edge of this.edges) {
      if (adj.has(edge.source) && adj.has(edge.target)) {
        adj.get(edge.source).push(edge.target);
        adj.get(edge.target).push(edge.source);
      }
    }

    const visited = new Set();
    let clusterIdx = 1;
    const computedClusters = [];

    for (const nodeId of this.nodes.keys()) {
      if (!visited.has(nodeId)) {
        const clusterMembers = [];
        const queue = [nodeId];
        visited.add(nodeId);

        while (queue.length > 0) {
          const curr = queue.shift();
          clusterMembers.push(curr);
          for (const neighbor of adj.get(curr) || []) {
            if (!visited.has(neighbor)) {
              visited.add(neighbor);
              queue.push(neighbor);
            }
          }
        }

        if (clusterMembers.length >= 2) {
          const clusterId = `SYN-RING-0${clusterIdx++}`;
          let totalScore = 0;
          for (const m of clusterMembers) {
            const node = this.nodes.get(m);
            if (node) {
              node.cluster_id = clusterId;
              totalScore += node.risk_score;
            }
          }

          const avgRisk = parseFloat((totalScore / clusterMembers.length).toFixed(1));
          computedClusters.push({
            id: clusterId,
            name: avgRisk >= 75 ? `High-Velocity Syndicate #${clusterId}` : `Linked Identity Cluster #${clusterId}`,
            threat_level: avgRisk >= 75 ? 'CRITICAL' : avgRisk >= 50 ? 'ELEVATED' : 'MONITORED',
            member_count: clusterMembers.length,
            average_risk: avgRisk,
            member_nodes: clusterMembers
          });
        }
      }
    }

    return computedClusters;
  }

  /**
   * Retrieves graph topology formatted for Canvas / SVG rendering
   */
  getGraphVisualizationData() {
    return {
      nodes: Array.from(this.nodes.values()),
      edges: this.edges,
      clusters: this.detectSyndicates()
    };
  }

  /**
   * Queries if a specific entity (device, IP, or VPA) is part of a high-risk syndicate
   */
  checkEntityRisk(entityId) {
    const node = this.nodes.get(entityId);
    if (!node || node.cluster_id === 'unassigned') {
      return { is_syndicate_member: false, syndicate_multiplier: 1.0 };
    }
    return {
      is_syndicate_member: true,
      cluster_id: node.cluster_id,
      syndicate_multiplier: node.risk_score >= 70 ? 1.6 : 1.25,
      node_risk: node.risk_score
    };
  }
}

const ringHunter = new RingHunterEngine();

module.exports = {
  RingHunterEngine,
  ringHunter
};
