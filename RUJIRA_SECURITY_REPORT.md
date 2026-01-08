# Rujira Ghost Credit Security Audit Report

**Target:** https://github.com/code-423n4/2025-12-rujira
**Audit Contest:** Code4rena - Rujira (Dec 16, 2025 - Jan 16, 2026)
**Prize Pool:** $40,000 USDC
**Auditor:** Automated Security Analysis
**Date:** January 8, 2026

---

## Executive Summary

During the security audit of the Rujira Ghost Credit protocol, I identified **1 Critical** and **1 High** severity vulnerability in the liquidation and LTV calculation logic. These vulnerabilities can lead to:

1. **Division by Zero DoS** - Blocking liquidations when collateral is fully drained
2. **Bad Debt Accumulation** - Protocol insolvency due to unliquidatable positions

---

## Finding #1: Division by Zero in `adjusted_ltv()` Causes Permanent DoS on Liquidation

### Severity: CRITICAL

### Vulnerability Location

**File:** `contracts/rujira-ghost-credit/src/account.rs`
**Lines:** 152-176

```rust
pub fn adjusted_ltv(&self) -> Decimal {
    let collateral = self
        .collaterals
        .iter()
        .map(|x| x.value_adjusted)
        .collect::<Vec<Decimal>>()
        .into_iter()
        .reduce(|a, b| a + b)
        .unwrap_or_default();  // Can be zero!

    let debt = self
        .debts
        .iter()
        .map(|x| x.value)
        .collect::<Vec<Decimal>>()
        .into_iter()
        .reduce(|a, b| a + b)
        .unwrap_or_default();

    if debt.is_zero() {
        return Decimal::zero();
    }

    debt.div(collateral)  // PANIC: Division by zero when collateral == 0 but debt > 0
}
```

### Vulnerability Logic

The `adjusted_ltv()` function calculates the Loan-to-Value ratio as `debt / collateral`. The code correctly handles the case when `debt == 0` (returns zero), but **fails to handle** the case when `collateral == 0` and `debt > 0`.

When this edge case occurs:
- `collateral = Decimal::zero()` (0.0)
- `debt > 0` (non-zero)
- The division `debt.div(collateral)` causes a **panic** in CosmWasm's `Decimal::div()` implementation

This panic causes the entire transaction to revert, including all liquidation attempts.

### Root Cause

The developer assumed that if an account has debt, it must have collateral. However, this assumption is broken in the following scenarios:

1. **Oracle Price Manipulation:** If oracle prices for all collateral assets drop to zero (or the oracle becomes unavailable), `value_adjusted` becomes zero
2. **Collateral Delisting:** If all collateral denoms are removed from `collateral_ratios` via `SudoMsg::SetCollateral`, existing positions would have zero adjusted collateral
3. **Edge Case in Liquidation:** A malicious liquidator could potentially drain all collateral via `LiquidateMsg::Execute` through a carefully crafted swap that returns zero tokens

### Attack Vector

```
1. Attacker creates a credit account with minimal collateral
2. Attacker borrows maximum allowed amount
3. Attacker triggers a condition where collateral value becomes zero:
   - Option A: Wait for extreme oracle price drop
   - Option B: Exploit oracle manipulation
   - Option C: Use liquidation preference messages to route collateral swap
              through a malicious contract that returns zero tokens
4. Once collateral == 0 and debt > 0:
   - All calls to `adjusted_ltv()` will panic
   - `check_safe()` panics -> Cannot validate account health
   - `check_unsafe()` panics -> Cannot initiate liquidation
   - `DoLiquidate` panics -> Ongoing liquidation fails
5. Result: Position becomes permanently unliquidatable
6. Protocol accumulates bad debt equal to the outstanding debt
```

### Impact

- **Financial Loss:** Bad debt accumulates in the lending pool
- **Protocol Insolvency:** Depositors cannot withdraw funds equal to bad debt
- **DoS:** Any interaction with the affected account reverts
- **Cascading Failure:** Multiple such positions could drain the entire vault

### Proof of Concept

```rust
// Test case demonstrating the vulnerability
#[test]
#[should_panic(expected = "divide by zero")]
fn test_division_by_zero_in_ltv() {
    use cosmwasm_std::Decimal;
    use std::ops::Div;

    // Simulate: collateral = 0, debt = 1000
    let collateral = Decimal::zero();
    let debt = Decimal::from_ratio(1000u128, 1u128);

    // This check exists in the code
    if debt.is_zero() {
        // Would return zero, but debt is NOT zero
    }

    // This line panics!
    let _ltv = debt.div(collateral);
}

// Integration test for Rujira
#[test]
fn test_liquidation_dos_via_zero_collateral() {
    let mut app = mock_rujira_app();
    let owner = app.api().addr_make("owner");
    let attacker = app.api().addr_make("attacker");

    // Setup: Create account with collateral and borrow
    // ...

    // Manipulate oracle to set collateral price to 0
    app.init_modules(|router, _api, _storage| {
        router.stargate.with_prices(vec![
            ("BTC", Decimal::zero()),  // Price drops to 0
        ]);
    });

    // Attempt liquidation - THIS WILL PANIC
    let result = ghost_credit.liquidate(&mut app, &account, vec![]);

    // Transaction reverts due to division by zero
    // Account becomes unliquidatable
    // Bad debt accumulates
}
```

### Recommended Fix

Add a zero-collateral check before division:

```rust
pub fn adjusted_ltv(&self) -> Decimal {
    let collateral = self
        .collaterals
        .iter()
        .map(|x| x.value_adjusted)
        .reduce(|a, b| a + b)
        .unwrap_or_default();

    let debt = self
        .debts
        .iter()
        .map(|x| x.value)
        .reduce(|a, b| a + b)
        .unwrap_or_default();

    if debt.is_zero() {
        return Decimal::zero();
    }

    // FIX: Handle zero collateral case
    if collateral.is_zero() {
        return Decimal::MAX;  // Infinite LTV = maximally unsafe
    }

    debt.div(collateral)
}
```

This ensures that accounts with zero collateral but non-zero debt are treated as maximally unsafe (infinite LTV), allowing liquidation to proceed.

---

## Finding #2: Slippage Validation Bypass via Zero-Value Swaps

### Severity: HIGH

### Vulnerability Location

**File:** `contracts/rujira-ghost-credit/src/account.rs`
**Lines:** 247-281

```rust
pub fn validate_liquidation(
    &self,
    deps: Deps,
    config: &Config,
    old: &Self,
) -> Result<(), ContractError> {
    let balance = self.balance();
    let spent = old.balance().sent(&balance);

    // ... order validation ...

    let spent_usd = spent.value_usd(deps.querier)?;
    let repaid = old.debt().sent(&self.debt());
    let repaid_usd = repaid.value_usd(deps.querier)?;

    let slippage = spent_usd
        .checked_sub(repaid_usd)
        .unwrap_or_default()  // If repaid > spent, slippage = 0
        .checked_div(spent_usd)
        .unwrap_or_default();  // If spent_usd = 0, slippage = 0

    // Check against config liquidation slip
    if !slippage.is_zero() {
        ensure!(
            slippage.le(&config.liquidation_max_slip),
            ContractError::LiquidationMaxSlipExceeded { slip: slippage }
        );
    }

    Ok(())
}
```

### Vulnerability Logic

The slippage calculation has two issues:

1. **Zero Division Bypass:** When `spent_usd == 0`, `checked_div` returns `Decimal::zero()` (via `unwrap_or_default()`), bypassing the slippage check entirely

2. **Negative Slippage Bypass:** When `repaid_usd > spent_usd` (liquidator receives more than expected), `checked_sub` underflows and returns 0, again bypassing the check

### Attack Vector

A malicious liquidator can:
1. Execute a liquidation with a swap that reports zero spent value
2. Or execute a "reverse swap" where the output exceeds input value
3. Bypass slippage protection and extract excess value from the account

### Recommended Fix

```rust
// Ensure spent_usd > 0 before calculating slippage
if spent_usd.is_zero() {
    return Err(ContractError::InvalidLiquidation {
        reason: "Zero collateral spent".to_string()
    });
}

// Calculate slippage properly
let slippage = if repaid_usd >= spent_usd {
    Decimal::zero()  // No slippage (or profit for protocol)
} else {
    spent_usd.checked_sub(repaid_usd)?.checked_div(spent_usd)?
};
```

---

## Summary of Findings

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| 1 | Division by Zero in `adjusted_ltv()` | CRITICAL | Open |
| 2 | Slippage Validation Bypass | HIGH | Open |

---

## Disclaimer

This security audit report is provided for informational purposes within the context of the Code4rena bug bounty program. The findings represent potential vulnerabilities identified through static analysis and should be verified by the protocol team.
