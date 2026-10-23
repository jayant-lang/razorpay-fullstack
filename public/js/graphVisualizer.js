/**
 * ==============================================================================
 * AegisRisk AI - RingHunter Canvas Network Graph Visualizer (Classic White Theme)
 * Renders nodes (devices, VPAs, IPs, phones) and edges with clean enterprise styling.
 * ==============================================================================
 */

class GraphVisualizer {
  constructor(canvasId) {
    this.canvas = document.getElementById(canvasId);
    if (!this.canvas) return;
    this.ctx = this.canvas.getContext('2d');
    this.nodes = [];
    this.edges = [];
    this.animationFrame = null;
    this.hoveredNode = null;

    this.initEvents();
  }

  setData(graphData) {
    const width = this.canvas.width;
    const height = this.canvas.height;

    // Position nodes nicely across the canvas
    const nodes = graphData.nodes || [];
    const count = nodes.length;

    this.nodes = nodes.map((n, idx) => {
      const angle = (idx / (count || 1)) * Math.PI * 2;
      const radius = 110 + ((idx % 3) * 50);
      return {
        ...n,
        x: (width / 2) + Math.cos(angle) * radius + (Math.random() * 30 - 15),
        y: (height / 2) + Math.sin(angle) * radius + (Math.random() * 30 - 15),
        vx: 0,
        vy: 0,
        radius: n.type === 'device' ? 14 : 11
      };
    });

    this.edges = (graphData.edges || []).map(e => ({
      ...e,
      sourceNode: this.nodes.find(n => n.id === e.source),
      targetNode: this.nodes.find(n => n.id === e.target)
    })).filter(e => e.sourceNode && e.targetNode);

    this.startAnimation();
  }

  initEvents() {
    this.canvas.addEventListener('mousemove', (e) => {
      const rect = this.canvas.getBoundingClientRect();
      const scaleX = this.canvas.width / rect.width;
      const scaleY = this.canvas.height / rect.height;
      const mouseX = (e.clientX - rect.left) * scaleX;
      const mouseY = (e.clientY - rect.top) * scaleY;

      this.hoveredNode = null;
      for (const node of this.nodes) {
        const dist = Math.hypot(node.x - mouseX, node.y - mouseY);
        if (dist <= node.radius + 6) {
          this.hoveredNode = node;
          break;
        }
      }
    });
  }

  startAnimation() {
    if (this.animationFrame) cancelAnimationFrame(this.animationFrame);

    const render = () => {
      this.draw();
      this.animationFrame = requestAnimationFrame(render);
    };
    render();
  }

  draw() {
    const ctx = this.ctx;
    const width = this.canvas.width;
    const height = this.canvas.height;

    // Clean white background
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, width, height);

    // Draw subtle grid lines
    ctx.strokeStyle = '#f1f5f9';
    ctx.lineWidth = 1;
    for (let x = 0; x < width; x += 40) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, height);
      ctx.stroke();
    }
    for (let y = 0; y < height; y += 40) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(width, y);
      ctx.stroke();
    }

    // Draw Edges
    for (const edge of this.edges) {
      ctx.beginPath();
      ctx.moveTo(edge.sourceNode.x, edge.sourceNode.y);
      ctx.lineTo(edge.targetNode.x, edge.targetNode.y);
      ctx.strokeStyle = '#94a3b8';
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }

    // Draw Nodes
    for (const node of this.nodes) {
      const isHovered = this.hoveredNode && this.hoveredNode.id === node.id;

      // Halo
      if (isHovered) {
        ctx.beginPath();
        ctx.arc(node.x, node.y, node.radius + 6, 0, Math.PI * 2);
        ctx.fillStyle = this.getNodeColor(node.type, 0.15);
        ctx.fill();
      }

      // Node Body
      ctx.beginPath();
      ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
      ctx.fillStyle = this.getNodeColor(node.type, 1.0);
      ctx.fill();
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = 2;
      ctx.stroke();

      // Node Label
      ctx.font = isHovered ? 'bold 11px Inter, sans-serif' : '500 10px Inter, sans-serif';
      ctx.fillStyle = isHovered ? '#091e42' : '#42526e';
      ctx.textAlign = 'center';
      ctx.fillText(node.label || node.id, node.x, node.y + node.radius + 13);
    }
  }

  getNodeColor(type, alpha = 1.0) {
    if (type === 'device') return `rgba(222, 53, 11, ${alpha})`;
    if (type === 'vpa') return `rgba(82, 67, 170, ${alpha})`;
    if (type === 'ip') return `rgba(255, 139, 0, ${alpha})`;
    return `rgba(0, 82, 204, ${alpha})`;
  }
}

window.GraphVisualizer = GraphVisualizer;
