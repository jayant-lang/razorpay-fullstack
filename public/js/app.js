/**
 * AegisRisk AI - Main Application Controller
 * Handles UI views, real-time data binding, modals, and interactive AI risk features.
 */

document.addEventListener('DOMContentLoaded', async () => {
  await auth.init();

  let graphVisualizer = null;

  // View Navigation System
  const navButtons = document.querySelectorAll('.nav-item');
  const views = document.querySelectorAll('.content-view');

  const switchView = (viewName) => {
    navButtons.forEach(btn => {
      if (btn.dataset.view === viewName) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });

    views.forEach(view => {
      if (view.id === `view-${viewName}`) {
        view.classList.add('active');
      } else {
        view.classList.remove('active');
      }
    });

    // View specific hooks
    if (viewName === 'ring-hunter') {
      loadSyndicateGraph();
    } else if (viewName === 'the-bar') {
      loadBenchmarks();
    } else if (viewName === 'defend-ai') {
      loadDisputes();
    } else if (viewName === 'return-guard') {
      loadPincodes();
    } else if (viewName === 'spike-shield') {
      loadVelocityRules();
    } else if (viewName === 'security-hub') {
      loadSessions();
    } else if (viewName === 'compliance') {
      loadComplianceChecklist();
    }
  };

  navButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      switchView(btn.dataset.view);
    });
  });

  // Toast Notification Helper
  window.showToast = (message, type = 'info') => {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = `<span>${type === 'success' ? '✅' : type === 'error' ? '❌' : 'ℹ️'}</span> <div>${message}</div>`;
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 4000);
  };

  // ==========================================
  // VIEW 1: RISK OPERATIONS CENTER (ROC)
  // ==========================================
  const loadTransactions = async () => {
    try {
      const riskLevel = document.getElementById('filter-risk-level')?.value || '';
      const res = await api.get('/risk/transactions', { page: 1, limit: 15, risk_level: riskLevel });
      if (res.success && res.data?.transactions) {
        renderTransactionsTable(res.data.transactions);
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  const renderTransactionsTable = (txns) => {
    const tbody = document.getElementById('transactions-tbody');
    if (!tbody) return;
    tbody.innerHTML = '';

    txns.forEach(t => {
      const tr = document.createElement('tr');
      const timeStr = new Date(t.created_at).toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' });
      
      const badgeClass = t.risk_level === 'CRITICAL' ? 'badge-rose' : t.risk_level === 'HIGH' ? 'badge-amber' : t.risk_level === 'MEDIUM' ? 'badge-cyan' : 'badge-emerald';
      const decisionBadge = t.decision === 'BLOCK' ? 'badge-rose' : (t.decision === 'CHALLENGE_2FA' || t.decision === 'CHALLENGE') ? 'badge-amber' : t.decision === 'PREPAID_ONLY' ? 'badge-purple' : 'badge-emerald';
      const methodBadge = t.payment_method === 'cod' ? 'badge-amber' : t.payment_method === 'upi' ? 'badge-cyan' : 'badge-purple';

      tr.innerHTML = `
        <td><strong class="font-mono text-blue" style="font-size: 0.8rem;">${t.id}</strong></td>
        <td class="text-xs text-muted" style="white-space: nowrap;">${timeStr}</td>
        <td>
          <div style="font-weight: 600; color: #091e42; font-size: 0.82rem;">${t.customer_email || 'customer@gmail.com'}</div>
          <div class="text-xs text-muted">${t.customer_phone || '+91 98000 00000'}</div>
        </td>
        <td>
          <span class="badge ${methodBadge}">${(t.payment_method || 'CARD').toUpperCase()}</span>
        </td>
        <td style="font-weight: 700; color: #091e42;">₹${(t.amount || 0).toLocaleString('en-IN')}</td>
        <td class="font-mono text-xs" style="color: #42526e;">${t.shipping_pincode || '110001'}</td>
        <td>
          <div class="risk-meter">
            <span class="badge ${badgeClass}">${t.risk_score}</span>
            <div class="risk-bar-track">
              <div class="risk-bar-fill ${t.risk_level ? t.risk_level.toLowerCase() : 'safe'}" style="width: ${Math.min(100, Math.max(10, t.risk_score))}%;"></div>
            </div>
          </div>
        </td>
        <td><span class="badge ${decisionBadge}">${t.decision}</span></td>
        <td>
          <button class="btn btn-secondary btn-sm btn-inspect-txn" data-id="${t.id}">Inspect</button>
        </td>
      `;
      tbody.appendChild(tr);
    });

    // Attach inspect listeners
    document.querySelectorAll('.btn-inspect-txn').forEach(btn => {
      btn.addEventListener('click', () => inspectTransaction(btn.dataset.id));
    });
  };

  const inspectTransaction = async (txnId) => {
    try {
      const res = await api.get(`/risk/transactions/${txnId}`);
      if (res.success && res.data?.transaction) {
        const txn = res.data.transaction;
        const shap = res.data.shap_explanation;
        
        document.getElementById('modal-txn-id').textContent = `Transaction: ${txn.id}`;
        document.getElementById('modal-txn-time').textContent = `Processed: ${new Date(txn.created_at).toLocaleString('en-IN')}`;

        const modalBody = document.getElementById('modal-txn-body');
        modalBody.innerHTML = `
          <div class="dashboard-row equal-split mb-4" style="margin-bottom: 16px;">
            <div class="dashboard-card" style="padding: 14px; background: #f8fafc; border: 1px solid var(--border-subtle);">
              <span class="text-xs text-muted" style="font-weight: 700; text-transform: uppercase;">Customer & Order</span>
              <div class="text-sm font-semibold mt-1" style="color: #091e42;">${txn.customer_email}</div>
              <div class="text-xs text-muted">${txn.customer_phone} | Pincode: ${txn.shipping_pincode}</div>
              <div class="text-sm font-semibold text-blue mt-2">Amount: ₹${txn.amount.toLocaleString('en-IN')} (${txn.payment_method.toUpperCase()})</div>
            </div>
            <div class="dashboard-card" style="padding: 14px; background: #f8fafc; border: 1px solid var(--border-subtle);">
              <span class="text-xs text-muted" style="font-weight: 700; text-transform: uppercase;">Risk Assessment</span>
              <div class="text-lg font-bold mt-1" style="color: #091e42;">Score: ${txn.risk_score} / 100</div>
              <div class="mt-1"><span class="badge ${txn.decision === 'BLOCK' ? 'badge-rose' : txn.decision === 'CHALLENGE_2FA' ? 'badge-amber' : 'badge-emerald'}">Decision: ${txn.decision}</span></div>
              <div class="text-xs text-muted mt-1">IP: ${txn.ip_address} | Device: ${txn.device_fingerprint}</div>
            </div>
          </div>

          <h4 class="card-title text-sm mb-2" style="font-weight: 700; margin-bottom: 8px;">SHAP Explainability (Contributing Risk Drivers)</h4>
          <div style="display: flex; flex-direction: column; gap: 6px;">
            ${(shap?.feature_attributions || []).map(f => `
              <div style="display: flex; align-items: center; justify-content: space-between; padding: 8px 12px; background: #ffffff; border: 1px solid var(--border-subtle); border-radius: var(--radius-sm);">
                <span style="font-size: 0.84rem; color: var(--text-primary); font-weight: 500;">${f.name}</span>
                <span class="badge ${f.attribution > 0 ? 'badge-rose' : 'badge-emerald'}" style="font-family: 'JetBrains Mono', monospace;">
                  ${f.attribution > 0 ? '+' : ''}${f.attribution.toFixed(1)} pts
                </span>
              </div>
            `).join('')}
          </div>
        `;

        document.getElementById('txn-modal').classList.remove('hidden');
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  // Close modals
  document.getElementById('btn-close-modal')?.addEventListener('click', () => {
    document.getElementById('txn-modal').classList.add('hidden');
  });
  document.getElementById('btn-close-dossier-modal')?.addEventListener('click', () => {
    document.getElementById('dossier-modal').classList.add('hidden');
  });

  document.getElementById('btn-refresh-txns')?.addEventListener('click', loadTransactions);
  document.getElementById('filter-risk-level')?.addEventListener('change', loadTransactions);

  // ==========================================
  // VIEW 2: DEFENDAI CHARGEBACKS
  // ==========================================
  const loadDisputes = async () => {
    try {
      const res = await api.get('/disputes');
      if (res.success && res.data?.disputes) {
        renderDisputesTable(res.data.disputes);
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  const renderDisputesTable = (disputes) => {
    const tbody = document.getElementById('disputes-tbody');
    if (!tbody) return;
    tbody.innerHTML = '';

    disputes.forEach(d => {
      const tr = document.createElement('tr');
      const winProbPct = Math.round((d.win_probability || 0.5) * 100);
      const probClass = winProbPct >= 75 ? 'badge-emerald' : winProbPct >= 50 ? 'badge-blue' : 'badge-amber';
      const daysDue = Math.max(1, Math.ceil(((d.due_by || Date.now()) - Date.now()) / (1000 * 60 * 60 * 24)));

      tr.innerHTML = `
        <td><strong class="font-mono text-blue">${d.id}</strong></td>
        <td>
          <span class="badge badge-purple font-mono">${d.reason_code}</span>
          <div class="text-xs text-muted mt-1">${d.reason_description}</div>
        </td>
        <td>${d.network}</td>
        <td><strong>₹${(d.amount || 0).toLocaleString('en-IN')}</strong></td>
        <td><span class="badge ${probClass}">${winProbPct}% Win Rate</span></td>
        <td class="text-xs ${daysDue <= 3 ? 'text-rose font-semibold' : 'text-muted'}">${daysDue} days left</td>
        <td><span class="badge ${d.status === 'submitted' ? 'badge-blue' : d.status === 'won' ? 'badge-emerald' : 'badge-amber'}">${d.status.toUpperCase()}</span></td>
        <td>
          <button class="btn btn-primary btn-sm btn-view-dossier" data-id="${d.id}">View Dossier</button>
        </td>
      `;
      tbody.appendChild(tr);
    });

    document.querySelectorAll('.btn-view-dossier').forEach(btn => {
      btn.addEventListener('click', () => viewDisputeDossier(btn.dataset.id));
    });
  };

  const viewDisputeDossier = async (disputeId) => {
    try {
      const res = await api.get(`/disputes/${disputeId}`);
      if (res.success && res.data?.dispute) {
        const d = res.data.dispute;
        const dossier = d.dossier_data || {};

        document.getElementById('dossier-modal-title').textContent = `DefendAI Dossier: ${d.id} (${d.network} Reason Code ${d.reason_code})`;
        const bodyEl = document.getElementById('dossier-modal-body');

        bodyEl.innerHTML = `
          <div class="stats-grid mb-4">
            <div class="stat-card">
              <span class="text-xs text-muted">Win Probability</span>
              <div class="stat-value text-emerald">${Math.round((d.win_probability || 0.8) * 100)}%</div>
              <div class="stat-footer">Algorithmically Computed</div>
            </div>
            <div class="stat-card">
              <span class="text-xs text-muted">Expected Net Recovery</span>
              <div class="stat-value text-blue">₹${(dossier.expected_recovery_roi || d.amount).toLocaleString('en-IN')}</div>
              <div class="stat-footer">Less Arbitration Penalty</div>
            </div>
          </div>

          <h4 class="card-title text-sm mb-2">Automated Evidence Package</h4>
          <div class="checklist-grid mb-4">
            ${(dossier.evidence_checklist || []).map(item => `
              <div class="checklist-item">
                <span class="name">📄 ${item.name}</span>
                <span class="badge badge-emerald">${item.status}</span>
              </div>
            `).join('')}
          </div>

          <h4 class="card-title text-sm mb-2">Official Bank Representment Letter</h4>
          <pre class="sim-terminal" style="height: 220px; font-size: 11px; white-space: pre-wrap; background: #091e42; color: #ffffff; padding: 12px; border-radius: var(--radius-sm);">${dossier.representment_letter || 'Compiling letter...'}</pre>

          <div class="mt-4 flex gap-4" style="display: flex; justify-content: flex-end; gap: 12px;">
            <button class="btn btn-secondary" onclick="document.getElementById('dossier-modal').classList.add('hidden')">Close</button>
            <button class="btn btn-emerald" id="btn-submit-dossier-bank" data-id="${d.id}">Submit Representment to Bank</button>
          </div>
        `;

        document.getElementById('dossier-modal').classList.remove('hidden');

        document.getElementById('btn-submit-dossier-bank')?.addEventListener('click', async () => {
          try {
            await api.post(`/disputes/${d.id}/submit`, {});
            showToast('Representment letter submitted to card scheme!', 'success');
            document.getElementById('dossier-modal').classList.add('hidden');
            loadDisputes();
          } catch (e) {
            showToast(e.message, 'error');
          }
        });
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  // ==========================================
  // VIEW 3: RETURNGUARD RTO
  // ==========================================
  const loadPincodes = async () => {
    try {
      const res = await api.get('/rto/pincodes');
      if (res.success && res.data?.pincodes) {
        const container = document.getElementById('pincode-risk-container');
        if (!container) return;
        container.innerHTML = '';

        for (const [pin, info] of Object.entries(res.data.pincodes)) {
          const div = document.createElement('div');
          div.className = 'checklist-item';
          const badgeClass = info.risk_index > 0.5 ? 'badge-rose' : info.risk_index > 0.25 ? 'badge-amber' : 'badge-emerald';
          div.innerHTML = `
            <div>
              <strong class="font-mono text-blue">${pin}</strong> — ${info.city}, ${info.state} (${info.tier})
            </div>
            <span class="badge ${badgeClass}">${info.historical_rto_rate} RTO Rate</span>
          `;
          container.appendChild(div);
        }
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  document.getElementById('rto-score-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const amount = parseFloat(document.getElementById('rto-amount').value);
      const payment_type = document.getElementById('rto-payment-type').value;
      const delivery_pincode = document.getElementById('rto-pincode').value;
      const address_line = document.getElementById('rto-address').value;
      const customer_phone = document.getElementById('rto-phone').value;

      const res = await api.post('/rto/score', {
        order_amount: amount,
        payment_type,
        delivery_pincode,
        address_line,
        customer_phone
      });

      if (res.success && res.data?.order_risk) {
        const r = res.data.order_risk;
        const box = document.getElementById('rto-calc-result');
        box.classList.remove('hidden');

        const badgeClass = r.rto_risk_category === 'EXTREME' ? 'badge-rose' : r.rto_risk_category === 'HIGH' ? 'badge-amber' : 'badge-emerald';

        box.innerHTML = `
          <div class="card-nested mt-4">
            <div class="flex justify-between items-center mb-2" style="display:flex; justify-content:space-between;">
              <span class="text-xs text-muted">Predicted RTO Risk Score</span>
              <span class="badge ${badgeClass}">${r.rto_risk_score} / 100 (${r.rto_risk_category})</span>
            </div>
            <div class="text-sm font-semibold text-pure mt-1">Recommended Dynamic Action: <span class="text-emerald">${r.recommended_action}</span></div>
            ${r.incentive_offer ? `<div class="text-xs text-amber mt-2">💡 Incentive Trigger: ${r.incentive_offer.message}</div>` : ''}
            <div class="text-xs text-muted mt-2">Estimated RTO Logistics Cost if Returned: ₹${r.estimated_rto_cost}</div>
          </div>
        `;
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // ==========================================
  // VIEW 4: SPIKESHIELD & CIRCUIT BREAKER
  // ==========================================
  const loadVelocityRules = async () => {
    try {
      const res = await api.get('/rules');
      if (res.success && res.data?.rules) {
        const container = document.getElementById('rules-container');
        if (!container) return;
        container.innerHTML = '';

        res.data.rules.forEach(r => {
          const div = document.createElement('div');
          div.className = 'attack-card';
          const badgeClass = r.action === 'BLOCK' ? 'badge-rose' : (r.action === 'CHALLENGE_2FA' || r.action === 'CHALLENGE') ? 'badge-amber' : 'badge-purple';
          div.innerHTML = `
            <div>
              <div style="font-weight: 600; font-size: 0.86rem; color: #091e42;">${r.name}</div>
              <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.76rem; color: #42526e; background: #f4f6f8; border: 1px solid #ebecf0; padding: 2px 8px; border-radius: 3px; display: inline-block; margin-top: 4px;">${r.condition_dsl}</div>
            </div>
            <div style="display:flex; align-items: center; gap: 8px;">
              <span class="badge ${badgeClass}">${r.action}</span>
              <button class="btn btn-secondary btn-sm btn-delete-rule" data-id="${r.id}" title="Delete Rule">✕</button>
            </div>
          `;
          container.appendChild(div);
        });

        document.querySelectorAll('.btn-delete-rule').forEach(btn => {
          btn.addEventListener('click', async () => {
            await api.delete(`/rules/${btn.dataset.id}`);
            showToast('Rule deleted', 'info');
            loadVelocityRules();
          });
        });
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  document.getElementById('btn-toggle-breaker')?.addEventListener('click', async () => {
    try {
      const btn = document.getElementById('btn-toggle-breaker');
      const isEngaged = btn.textContent.includes('Disengage');
      const res = await api.post('/velocity/circuit-breaker/toggle', { active: !isEngaged, reason: 'Merchant Console Trigger' });
      if (res.success) {
        const nowActive = res.data.circuit_breaker.is_active;
        btn.textContent = nowActive ? 'Disengage Circuit Breaker' : 'Engage Circuit Breaker';
        btn.className = nowActive ? 'btn btn-secondary' : 'btn btn-danger';
        showToast(nowActive ? '🚨 Emergency Circuit Breaker ENGAGED!' : 'Circuit Breaker Disengaged. Normal flow restored.', nowActive ? 'error' : 'success');
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // ==========================================
  // VIEW 5: RINGHUNTER GRAPH
  // ==========================================
  const loadSyndicateGraph = async () => {
    try {
      if (!graphVisualizer) {
        graphVisualizer = new GraphVisualizer('syndicate-canvas');
      }
      const res = await api.get('/syndicates/graph');
      if (res.success && res.data?.graph) {
        graphVisualizer.setData(res.data.graph);

        const clustersContainer = document.getElementById('syndicate-clusters-list');
        if (clustersContainer) {
          clustersContainer.innerHTML = '';
          (res.data.graph.clusters || []).forEach(c => {
            const div = document.createElement('div');
            div.className = 'cluster-card';
            div.innerHTML = `
              <div class="cluster-header">
                <span class="cluster-name">${c.name}</span>
                <span class="badge ${c.threat_level === 'CRITICAL' ? 'badge-rose' : 'badge-amber'}">${c.threat_level}</span>
              </div>
              <div class="text-xs text-muted">Linked Entities: ${c.member_count} nodes</div>
              <div class="text-xs text-emerald mt-1">Average Cluster Risk: ${c.average_risk}/100</div>
            `;
            clustersContainer.appendChild(div);
          });
        }
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  document.getElementById('btn-refresh-graph')?.addEventListener('click', loadSyndicateGraph);

  // ==========================================
  // VIEW 6: THE BAR (ML BENCHMARKS)
  // ==========================================
  const loadBenchmarks = async () => {
    try {
      const threshold = document.getElementById('threshold-slider')?.value || '60';
      const aov = document.getElementById('econ-aov')?.value || '2500';
      const margin = (parseFloat(document.getElementById('econ-margin')?.value || '35') / 100).toString();
      const fee = document.getElementById('econ-fee')?.value || '1180';

      const res = await api.get('/benchmarks/evaluate', { threshold, aov, margin, dispute_fee: fee });
      if (res.success && res.data?.evaluation) {
        const ev = res.data.evaluation;
        const cur = ev.current_metrics;

        document.getElementById('bar-precision').textContent = `${(cur.precision * 100).toFixed(1)}%`;
        document.getElementById('bar-recall').textContent = `${(cur.recall * 100).toFixed(1)}%`;
        document.getElementById('bar-roc-auc').textContent = ev.roc_auc.toFixed(3);
        document.getElementById('bar-net-profit').textContent = `₹${(cur.net_profit_saved || 0).toLocaleString('en-IN')}`;
        document.getElementById('bar-optimal-thresh').textContent = `Max Profit at Threshold ${ev.optimal_threshold.toFixed(1)}`;

        // Confusion matrix
        document.getElementById('cm-tp').textContent = cur.tp;
        document.getElementById('cm-fp').textContent = cur.fp;
        document.getElementById('cm-fn').textContent = cur.fn;
        document.getElementById('cm-tn').textContent = cur.tn;

        // Economic breakdown
        document.getElementById('econ-fraud-saved').textContent = `+ ₹${cur.fraud_loss_saved.toLocaleString('en-IN')}`;
        document.getElementById('econ-false-decline').textContent = `- ₹${cur.false_decline_cost.toLocaleString('en-IN')}`;
        document.getElementById('econ-missed-loss').textContent = `- ₹${cur.missed_fraud_cost.toLocaleString('en-IN')}`;
        document.getElementById('econ-net-total').textContent = `₹${cur.net_profit_saved.toLocaleString('en-IN')}`;
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  const slider = document.getElementById('threshold-slider');
  slider?.addEventListener('input', () => {
    document.getElementById('thresh-slider-val').textContent = parseFloat(slider.value).toFixed(1);
    loadBenchmarks();
  });
  document.getElementById('econ-aov')?.addEventListener('change', loadBenchmarks);
  document.getElementById('econ-margin')?.addEventListener('change', loadBenchmarks);
  document.getElementById('econ-fee')?.addEventListener('change', loadBenchmarks);

  // ==========================================
  // VIEW 7: ATTACK SIMULATOR
  // ==========================================
  const logTerminal = (msg, type = 'info') => {
    const term = document.getElementById('sim-terminal-output');
    if (!term) return;
    const line = document.createElement('div');
    line.className = `term-line ${type}`;
    line.textContent = `[${new Date().toLocaleTimeString('en-IN')}] ${msg}`;
    term.appendChild(line);
    term.scrollTop = term.scrollHeight;
  };

  document.getElementById('btn-sim-bin-burst')?.addEventListener('click', async () => {
    logTerminal('🚀 Executing Card-Testing Velocity Attack Test (8 rapid transactions)...', 'warn');
    try {
      const res = await api.post('/simulator/attack', { attack_type: 'BIN_ATTACK_BURST' });
      if (res.success) {
        logTerminal(`🛡️ SPIKESHIELD SENTINEL: ${res.data.blocked_attempts} of ${res.data.total_attempts} attacks intercepted & BLOCKED!`, 'success');
        res.data.steps.forEach(s => {
          logTerminal(`  • Card ${s.card}: Risk ${s.score}/100 -> Decision: ${s.decision}`, s.decision === 'BLOCK' ? 'error' : 'info');
        });
        showToast(`Botnet Burst Intercepted: ${res.data.blocked_attempts} Blocked`, 'success');
        loadTransactions();
      }
    } catch (err) {
      logTerminal(`❌ Execution Error: ${err.message}`, 'error');
    }
  });

  document.getElementById('btn-sim-wardrobe-scam')?.addEventListener('click', async () => {
    logTerminal('📦 Submitting High-Value Wardrobe COD Order to Remote Logistics Hub...', 'warn');
    try {
      const res = await api.post('/simulator/attack', { attack_type: 'RTO_WARDROBING_SCAM' });
      if (res.success) {
        const rto = res.data.rto_analysis;
        logTerminal(`🛡️ ReturnGuard Intercepted: Score ${rto.rto_risk_score}/100 (${rto.rto_risk_category})`, 'success');
        logTerminal(`  • Recommended Action: ${res.data.action_taken}`, 'info');
        showToast('High-Risk COD Order Flagged by ReturnGuard', 'success');
      }
    } catch (err) {
      logTerminal(`❌ Execution Error: ${err.message}`, 'error');
    }
  });

  document.getElementById('btn-sim-dispute-hook')?.addEventListener('click', async () => {
    logTerminal('⚖️ Ingesting Inbound Visa 10.4 Chargeback Dispute Webhook from Gateway...', 'warn');
    try {
      const res = await api.post('/simulator/attack', { attack_type: 'DISPUTE_WEBHOOK_SIMULATION' });
      if (res.success) {
        logTerminal(`🛡️ DefendAI Auto-Compiled Bank Rebuttal Dossier for Dispute ${res.data.dispute_id}`, 'success');
        logTerminal(`  • Win Probability: ${Math.round(res.data.win_probability * 100)}% | Expected Recovery: ₹${res.data.expected_recovery.toLocaleString('en-IN')}`, 'info');
        showToast('Chargeback Webhook Processed & Rebuttal Dossier Compiled!', 'success');
        loadDisputes();
      }
    } catch (err) {
      logTerminal(`❌ Webhook Error: ${err.message}`, 'error');
    }
  });

  document.getElementById('btn-submit-live-eval')?.addEventListener('click', async () => {
    const amount = Number(document.getElementById('test-amount')?.value) || 1000;
    const payment_method = document.getElementById('test-method')?.value || 'upi';
    const payment_id = document.getElementById('test-payment-id')?.value || 'user@okhdfcbank';
    const shipping_pincode = document.getElementById('test-pincode')?.value || '110001';
    const shipping_address = document.getElementById('test-address')?.value || 'New Delhi';

    logTerminal(`⚡ Submitting Live Payment Evaluation (₹${amount.toLocaleString('en-IN')}, ${payment_method.toUpperCase()})...`, 'info');

    try {
      const payload = {
        amount,
        currency: 'INR',
        payment_method,
        shipping_pincode,
        shipping_address,
        customer_email: 'merchant.live@test.in',
        customer_phone: '9876543210',
        device_fingerprint: `dev_${Date.now().toString(36)}`
      };

      if (payment_method === 'upi') payload.upi_vpa = payment_id;
      if (payment_method === 'card') {
        payload.card_bin = payment_id.substring(0, 6) || '411111';
        payload.card_last4 = '4001';
      }

      const res = await api.post('/risk/evaluate', payload);
      if (res.success && res.data) {
        const d = res.data;
        const color = d.decision === 'ALLOW' ? 'success' : (d.decision === 'CHALLENGE' ? 'warning' : 'error');
        logTerminal(`✅ Real-Time Decision: ${d.decision} (Risk Score: ${d.risk_score}/100 - ${d.risk_level})`, color);
        logTerminal(`  - Txn ID: ${d.transaction_id} | Ingested to Database & Live Feed`, 'info');
        (d.risk_factors || []).forEach(f => {
          logTerminal(`  • Factor: ${f.factor} (Impact: ${f.impact})`, 'info');
        });
        showToast(`Transaction Evaluated: ${d.decision}`, d.decision === 'ALLOW' ? 'success' : 'info');
        loadTransactions();
      }
    } catch (err) {
      logTerminal(`❌ Evaluation Error: ${err.message}`, 'error');
    }
  });

  document.getElementById('btn-clear-sim-log')?.addEventListener('click', () => {
    const term = document.getElementById('sim-terminal-output');
    if (term) term.innerHTML = '<div class="term-line info">[SYS] Console cleared.</div>';
  });

  // ==========================================
  // VIEW 8: SECURITY & 2FA HUB
  // ==========================================
  document.getElementById('btn-setup-2fa')?.addEventListener('click', async () => {
    try {
      const res = await api.post('/auth/2fa/setup', {});
      if (res.success && res.data?.qr_code) {
        document.getElementById('qr-code-img').src = res.data.qr_code;
        document.getElementById('mfa-qr-modal').classList.remove('hidden');
        showToast('Scan the QR code with Google Authenticator or Authy', 'info');
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('btn-confirm-2fa')?.addEventListener('click', async () => {
    try {
      const token = document.getElementById('totp-verify-input').value;
      const res = await api.post('/auth/2fa/verify', { token });
      if (res.success) {
        showToast('2FA Multi-Factor Authentication enabled!', 'success');
        document.getElementById('mfa-qr-modal').classList.add('hidden');
        document.getElementById('mfa-status-badge').textContent = '2FA ACTIVE';
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  const loadSessions = () => {
    const container = document.getElementById('sessions-container');
    if (!container) return;
    container.innerHTML = `
      <div class="session-item">
        <div class="session-info">
          <div class="session-device">
            <span class="session-icon">💻</span>
            <div>
              <div class="session-title">Chrome Browser (Windows 11 x64)</div>
              <div class="session-meta">IP: 127.0.0.1 (Localhost / Protected Session) • Active Now</div>
            </div>
          </div>
          <span class="badge badge-emerald">CURRENT ACTIVE</span>
        </div>
      </div>
      <div class="session-item">
        <div class="session-info">
          <div class="session-device">
            <span class="session-icon">📱</span>
            <div>
              <div class="session-title">AegisRisk Merchant App (iOS 18.2)</div>
              <div class="session-meta">IP: 103.21.244.18 (New Delhi, IN) • Last Active 1 hour ago</div>
            </div>
          </div>
          <button class="btn btn-secondary btn-sm" onclick="showToast('Session revoked across mobile device', 'info')">Revoke</button>
        </div>
      </div>
    `;
  };

  // ==========================================
  // VIEW 9: COMPLIANCE CHECKLIST
  // ==========================================
  const loadComplianceChecklist = async () => {
    try {
      const res = await api.get('/admin/security-checklist');
      if (res.success && res.data?.checklist) {
        const container = document.getElementById('checklist-container');
        if (!container) return;
        container.innerHTML = '';

        res.data.checklist.forEach(item => {
          const div = document.createElement('div');
          div.className = 'checklist-item';
          div.innerHTML = `
            <div>
              <div class="text-xs text-muted">${item.category}</div>
              <div class="name">${item.item}</div>
            </div>
            <span class="badge badge-emerald">${item.status} (${item.grade})</span>
          `;
          container.appendChild(div);
        });
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  // Global search debounced listener
  let searchTimeout = null;
  document.getElementById('global-search-input')?.addEventListener('input', (e) => {
    clearTimeout(searchTimeout);
    searchTimeout = setTimeout(() => {
      loadTransactions(e.target.value.trim());
    }, 300);
  });

  // Quick Action Buttons
  document.getElementById('btn-quick-killswitch')?.addEventListener('click', () => {
    switchView('spike-shield');
  });
  document.getElementById('btn-quick-simulate')?.addEventListener('click', () => {
    switchView('simulator');
  });

  // Logout button
  document.getElementById('btn-logout')?.addEventListener('click', () => {
    auth.logout();
  });

  // Initial Data Load
  loadTransactions();
});
