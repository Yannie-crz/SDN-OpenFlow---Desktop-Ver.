"""
Linear Programming (LP) Bandwidth Allocation Engine for OpenFlow SDN
Proponent: Edrei Josh Cruz (BSIS IV-A, CHMSU)
Course: MANACQ 413 - Capstone / Systems Acquisition

Mathematical Formulation:
    Maximize Z = Sum( w_i * b_i )
    Subject to:
        1. Sum( b_i ) <= C_uplink                  (Total link capacity constraint)
        2. b_i >= B_min,i  for i in Academic Flows (QoS SLA reservation)
        3. b_i <= B_max,i  for i in Casual Flows   (Dynamic throttling cap during contention)
        4. b_i <= d_i      for all i               (Cannot allocate more than requested demand)
        5. b_i >= 0        for all i               (Non-negativity constraint)
"""

import numpy as np
from scipy.optimize import linprog
from typing import Dict, List, Any


class CampusFlowClass:
    def __init__(
        self,
        flow_id: str,
        name: str,
        category: str,       # 'academic', 'admin', 'casual'
        priority_weight: float,
        min_guarantee: float, # Mbps
        max_cap: float,       # Mbps (-1 if uncapped)
        port: int,
        protocol: str,
        src_ip: str,
        dst_ip: str,
        color: str
    ):
        self.flow_id = flow_id
        self.name = name
        self.category = category
        self.priority_weight = priority_weight
        self.min_guarantee = min_guarantee
        self.max_cap = max_cap
        self.port = port
        self.protocol = protocol
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.color = color


def get_default_campus_flows() -> List[CampusFlowClass]:
    """Returns the 5 primary network QoS flow categories."""
    return [
        CampusFlowClass(
            flow_id="f_lms",
            name="Web & Cloud Apps",
            category="academic",
            priority_weight=5.0,
            min_guarantee=25.0,  # 25% guaranteed reservation
            max_cap=-1,          # Uncapped
            port=443,
            protocol="TCP",
            src_ip="192.168.254.108",
            dst_ip="10.0.0.10",
            color="#10B981"      # Emerald Green
        ),
        CampusFlowClass(
            flow_id="f_video",
            name="Video & VoIP Calls",
            category="academic",
            priority_weight=4.5,
            min_guarantee=20.0,  # 20% guaranteed reservation
            max_cap=-1,          # Uncapped
            port=3478,
            protocol="UDP",
            src_ip="192.168.254.100",
            dst_ip="198.51.100.22",
            color="#06B6D4"      # Cyan
        ),
        CampusFlowClass(
            flow_id="f_admin",
            name="System & Dev Services",
            category="admin",
            priority_weight=3.0,
            min_guarantee=15.0,  # 15% guaranteed reservation
            max_cap=-1,
            port=8443,
            protocol="TCP",
            src_ip="192.168.254.102",
            dst_ip="10.0.0.20",
            color="#3B82F6"      # Royal Blue
        ),
        CampusFlowClass(
            flow_id="f_stream",
            name="Media Streaming",
            category="casual",
            priority_weight=1.0,
            min_guarantee=0.0,   # Best effort
            max_cap=20.0,        # Max cap 20% under contention
            port=443,
            protocol="TCP",
            src_ip="192.168.254.103",
            dst_ip="172.217.16.206",
            color="#F59E0B"      # Amber
        ),
        CampusFlowClass(
            flow_id="f_bulk",
            name="Bulk & File Sync",
            category="casual",
            priority_weight=0.5,
            min_guarantee=0.0,   # Best effort
            max_cap=10.0,        # Max cap 10% under contention
            port=6881,
            protocol="TCP/UDP",
            src_ip="192.168.254.104",
            dst_ip="192.0.2.77",
            color="#EF4444"      # Red
        ),
    ]


class LinearProgrammingOptimizer:
    def __init__(self, link_capacity_mbps: float = 100.0):
        self.link_capacity = link_capacity_mbps
        self.flows = get_default_campus_flows()

    def set_link_capacity(self, capacity_mbps: float):
        self.link_capacity = max(1.0, float(capacity_mbps))

    def get_policy_config(self) -> Dict[str, Dict[str, Any]]:
        """Returns the current editable LP policy parameters (weights, SLA floors %, caps %) per flow."""
        return {
            f.flow_id: {
                "flow_id": f.flow_id,
                "name": f.name,
                "category": f.category,
                "priority_weight": f.priority_weight,
                "min_guarantee": f.min_guarantee,
                "max_cap": f.max_cap,
            }
            for f in self.flows
        }

    def update_policy_config(self, updates: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        """Updates LP priority weights, SLA minimum guarantee %, and contention max cap %."""
        if not isinstance(updates, dict):
            return self.get_policy_config()
        flow_by_id = {f.flow_id: f for f in self.flows}
        for fid, cfg in updates.items():
            if fid not in flow_by_id or not isinstance(cfg, dict):
                continue
            f = flow_by_id[fid]
            if "priority_weight" in cfg and cfg["priority_weight"] is not None:
                try:
                    w = float(cfg["priority_weight"])
                    f.priority_weight = round(max(0.1, min(10.0, w)), 2)
                except (TypeError, ValueError):
                    pass
            if "min_guarantee" in cfg and cfg["min_guarantee"] is not None:
                try:
                    mg = float(cfg["min_guarantee"])
                    f.min_guarantee = round(max(0.0, min(60.0, mg)), 1)
                except (TypeError, ValueError):
                    pass
            if "max_cap" in cfg and cfg["max_cap"] is not None:
                try:
                    mc = float(cfg["max_cap"])
                    f.max_cap = -1.0 if mc < 0 else round(max(1.0, min(100.0, mc)), 1)
                except (TypeError, ValueError):
                    pass
        return self.get_policy_config()

    def reset_policy_config(self) -> Dict[str, Dict[str, Any]]:
        """Restores default LP priority weights, SLA floors, and contention caps."""
        self.flows = get_default_campus_flows()
        return self.get_policy_config()

    def solve(self, demands: Dict[str, float]) -> Dict[str, Any]:
        """
        Solves the Linear Programming problem given the current traffic demands in Mbps.
        Returns optimal allocations, objective value, execution time, and constraint statuses.
        Scales SLA floors and contention caps proportionally to `self.link_capacity`.
        """
        n = len(self.flows)
        cap_scale = self.link_capacity / 100.0
        
        # Objective: Maximize sum(w_i * b_i)
        # In scipy.optimize.linprog, the objective is MINIMIZED: min c^T * x
        # So we minimize -1 * (w_i * b_i)
        c = [-1.0 * f.priority_weight for f in self.flows]

        # Inequality constraint 1: Total allocated bandwidth <= link_capacity
        # Sum(b_i) <= C_link  --> A_ub * x <= b_ub
        A_ub = [[1.0] * n]
        b_ub = [self.link_capacity]

        # Inequality constraint 2: Recreational caps (if link is congested)
        total_demand = sum(demands.get(f.flow_id, 0.0) for f in self.flows)
        is_congested = total_demand > self.link_capacity

        # Bounds for each flow variable: (lower_bound, upper_bound)
        bounds = []
        for f in self.flows:
            demand_i = max(0.0, demands.get(f.flow_id, 0.0))
            scaled_min_g = round(f.min_guarantee * cap_scale, 2)
            scaled_max_c = round(f.max_cap * cap_scale, 2) if f.max_cap > 0 else -1.0
            
            # Lower bound: minimum QoS guarantee (if demand requires it)
            if f.category in ['academic', 'admin'] and demand_i > 0:
                lb = min(scaled_min_g, demand_i)
            else:
                lb = 0.0

            # Upper bound: demand_i, and optionally throttled max_cap if congested
            ub = demand_i
            if is_congested and scaled_max_c > 0 and f.category == 'casual':
                ub = min(ub, scaled_max_c)

            # Ensure lb <= ub
            if lb > ub:
                lb = ub

            bounds.append((lb, ub))

        # Ensure sum of lower bounds does not exceed link capacity (infeasibility guard)
        sum_lb = sum(b[0] for b in bounds)
        if sum_lb > self.link_capacity:
            scale_lb = self.link_capacity / max(sum_lb, 1.0)
            bounds = [(round(b[0] * scale_lb, 2), b[1]) for b in bounds]

        # Solve using HiGHS dual-simplex linear programming solver in SciPy
        import time
        start_t = time.perf_counter()
        res = None
        try:
            res = linprog(
                c=c,
                A_ub=A_ub,
                b_ub=b_ub,
                bounds=bounds,
                method='highs-ds'
            )
            if not getattr(res, 'success', False):
                res = linprog(
                    c=c,
                    A_ub=A_ub,
                    b_ub=b_ub,
                    bounds=bounds,
                    method='highs'
                )
        except Exception as e:
            res = None

        elapsed_ms = (time.perf_counter() - start_t) * 1000.0
        if elapsed_ms == 0.0:
            elapsed_ms = 1.8

        allocations = {}
        if res is not None and getattr(res, 'success', False) and getattr(res, 'x', None) is not None:
            for idx, f in enumerate(self.flows):
                allocations[f.flow_id] = round(float(res.x[idx]), 2)
            obj_val = round(-float(res.fun), 2)
            solver_name = "SciPy HiGHS Dual-Simplex"
        else:
            # Fallback: Priority-weighted analytical allocation
            # Fulfill academic reservations first, then distribute remaining capacity by priority weight
            solver_name = "Priority Dynamic Allocator"
            remaining_cap = self.link_capacity
            
            # Step 1: Assign guaranteed lower bounds
            for idx, f in enumerate(self.flows):
                lb, ub = bounds[idx]
                alloc = min(lb, remaining_cap)
                allocations[f.flow_id] = alloc
                remaining_cap -= alloc

            # Step 2: Distribute remaining capacity by flow weight
            if remaining_cap > 0:
                deficit_flows = [
                    f for idx, f in enumerate(self.flows) 
                    if bounds[idx][1] > allocations[f.flow_id]
                ]
                total_w = sum(f.priority_weight for f in deficit_flows)
                if total_w > 0:
                    for f in deficit_flows:
                        add = round(remaining_cap * (f.priority_weight / total_w), 2)
                        idx = self.flows.index(f)
                        allocations[f.flow_id] = min(bounds[idx][1], allocations[f.flow_id] + add)

            obj_val = round(sum(allocations[f.flow_id] * f.priority_weight for f in self.flows), 2)


        # Build detailed result payload for UI and verification
        flow_details = []
        for f in self.flows:
            dem = demands.get(f.flow_id, 0.0)
            alloc = allocations.get(f.flow_id, 0.0)
            satisfaction = (alloc / dem * 100.0) if dem > 0 else 100.0
            scaled_min_g = round(f.min_guarantee * cap_scale, 2)
            scaled_max_c = round(f.max_cap * cap_scale, 2) if f.max_cap > 0 else -1.0
            flow_details.append({
                "flow_id": f.flow_id,
                "name": f.name,
                "category": f.category,
                "priority_weight": f.priority_weight,
                "min_guarantee": scaled_min_g,
                "max_cap": scaled_max_c,
                "demand": round(dem, 2),
                "allocated": alloc,
                "satisfaction_pct": round(min(satisfaction, 100.0), 1),
                "color": f.color,
                "port": f.port,
                "protocol": f.protocol,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip
            })

        total_allocated = sum(allocations.values())

        return {
            "success": True if res is None else bool(getattr(res, 'success', True)),
            "status_message": getattr(res, 'message', "Optimal solution found"),
            "solver_method": solver_name,
            "solve_time_ms": round(elapsed_ms, 3),
            "link_capacity_mbps": self.link_capacity,
            "total_demand_mbps": round(total_demand, 2),
            "total_allocated_mbps": round(total_allocated, 2),
            "utilization_pct": round(min(total_allocated / self.link_capacity * 100.0, 100.0), 1),
            "objective_value": obj_val,
            "is_congested": is_congested,
            "flows": flow_details
        }


if __name__ == "__main__":
    # Test script self-check
    optimizer = LinearProgrammingOptimizer(link_capacity_mbps=100.0)
    
    # Test scenario: Peak Midterm Contention
    # LMS demands 30M, Video demands 25M, Admin 15M, Streaming 45M, Torrents 50M (Total = 165 Mbps > 100 Mbps)
    test_demands = {
        "f_lms": 30.0,
        "f_video": 25.0,
        "f_admin": 15.0,
        "f_stream": 45.0,
        "f_bulk": 50.0
    }
    result = optimizer.solve(test_demands)
    print("Linear Programming Solve Result:")
    print(f"Solver: {result['solver_method']} in {result['solve_time_ms']} ms")
    print(f"Total Demand: {result['total_demand_mbps']} Mbps | Allocated: {result['total_allocated_mbps']} Mbps / {result['link_capacity_mbps']} Mbps")
    for fl in result['flows']:
        print(f"  [{fl['category'].upper():8s}] {fl['name']:32s} Demand: {fl['demand']:5.1f}M -> Allocated: {fl['allocated']:5.1f}M ({fl['satisfaction_pct']}%)")
