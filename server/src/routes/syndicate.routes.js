/**
 * AegisRisk AI - RingHunter Syndicate Graph Intelligence Routes
 */

const express = require('express');
const router = express.Router();
const { query } = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { ringHunter } = require('../engines/ringHunter');

/**
 * GET /api/v1/syndicates/graph
 * Returns graph nodes, edges, and clusters for visualization
 */
router.get('/graph', requireAuth, async (req, res, next) => {
  try {
    const nodes = await query('SELECT * FROM syndicate_nodes');
    const edges = await query('SELECT * FROM syndicate_edges');

    // Populate in-memory engine if empty
    if (ringHunter.nodes.size === 0) {
      nodes.forEach(n => ringHunter.addNode(n));
      edges.forEach(e => ringHunter.addEdge(e));
    }

    const graphData = ringHunter.getGraphVisualizationData();

    res.json({
      success: true,
      data: {
        graph: graphData
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/v1/syndicates/clusters
 * List identified syndicates
 */
router.get('/clusters', requireAuth, async (req, res, next) => {
  try {
    const clusters = ringHunter.detectSyndicates();
    res.json({
      success: true,
      data: { clusters }
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
