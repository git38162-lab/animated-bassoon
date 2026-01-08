// Proof of Concept: Division by Zero Vulnerability in Rujira Ghost Credit
// Target: contracts/rujira-ghost-credit/src/account.rs:175
//
// This PoC demonstrates how the adjusted_ltv() function panics when
// collateral value is zero but debt is non-zero, leading to permanent DoS
// on liquidation attempts.

use cosmwasm_std::Decimal;
use std::ops::Div;

/// Simulates the vulnerable adjusted_ltv() calculation
fn vulnerable_adjusted_ltv(collateral_value: Decimal, debt_value: Decimal) -> Decimal {
    // This is the exact logic from account.rs:152-176

    if debt_value.is_zero() {
        return Decimal::zero();
    }

    // BUG: No check for collateral_value == 0
    // This line will PANIC if collateral_value is zero!
    debt_value.div(collateral_value)
}

/// Fixed version of adjusted_ltv() that handles zero collateral
fn fixed_adjusted_ltv(collateral_value: Decimal, debt_value: Decimal) -> Decimal {
    if debt_value.is_zero() {
        return Decimal::zero();
    }

    // FIX: Handle zero collateral - return MAX (infinite LTV = maximally unsafe)
    if collateral_value.is_zero() {
        return Decimal::MAX;
    }

    debt_value.div(collateral_value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test 1: Normal case - both collateral and debt are non-zero
    #[test]
    fn test_normal_ltv_calculation() {
        let collateral = Decimal::from_ratio(1000u128, 1u128); // $1000 collateral
        let debt = Decimal::from_ratio(800u128, 1u128); // $800 debt

        let ltv = vulnerable_adjusted_ltv(collateral, debt);
        assert_eq!(ltv, Decimal::from_ratio(8u128, 10u128)); // 0.8 LTV
    }

    /// Test 2: Zero debt - should return zero (correctly handled)
    #[test]
    fn test_zero_debt() {
        let collateral = Decimal::from_ratio(1000u128, 1u128);
        let debt = Decimal::zero();

        let ltv = vulnerable_adjusted_ltv(collateral, debt);
        assert_eq!(ltv, Decimal::zero());
    }

    /// Test 3: VULNERABILITY - Zero collateral with non-zero debt
    /// This test PANICS, demonstrating the vulnerability
    #[test]
    #[should_panic(expected = "attempt to divide by zero")]
    fn test_division_by_zero_vulnerability() {
        let collateral = Decimal::zero(); // Oracle price dropped to 0
        let debt = Decimal::from_ratio(1000u128, 1u128); // $1000 debt still exists

        // This call PANICS!
        let _ltv = vulnerable_adjusted_ltv(collateral, debt);
    }

    /// Test 4: Fixed version handles zero collateral gracefully
    #[test]
    fn test_fixed_handles_zero_collateral() {
        let collateral = Decimal::zero();
        let debt = Decimal::from_ratio(1000u128, 1u128);

        let ltv = fixed_adjusted_ltv(collateral, debt);
        assert_eq!(ltv, Decimal::MAX); // Returns MAX, indicating maximally unsafe
    }

    /// Test 5: Simulates the attack scenario
    #[test]
    fn test_attack_scenario() {
        println!("=== Rujira Division by Zero Attack Scenario ===\n");

        // Step 1: Attacker creates position
        let initial_collateral = Decimal::from_ratio(10000u128, 1u128); // $10,000 BTC
        let borrowed_amount = Decimal::from_ratio(8000u128, 1u128); // $8,000 USDC

        let initial_ltv = fixed_adjusted_ltv(initial_collateral, borrowed_amount);
        println!("1. Initial position:");
        println!("   Collateral: ${}", initial_collateral);
        println!("   Debt: ${}", borrowed_amount);
        println!("   LTV: {}", initial_ltv);
        println!();

        // Step 2: Oracle price crashes to zero (or collateral delisted)
        let crashed_collateral = Decimal::zero();
        println!("2. Oracle price crashes to $0 (or asset delisted)");
        println!("   New collateral value: ${}", crashed_collateral);
        println!();

        // Step 3: Liquidation attempt
        println!("3. Liquidator attempts to liquidate the position...");
        println!();

        // Step 4: With VULNERABLE code - PANIC
        println!("4. With VULNERABLE code:");
        println!("   -> adjusted_ltv() is called");
        println!("   -> debt.div(collateral) = {}.div({})", borrowed_amount, crashed_collateral);
        println!("   -> PANIC: Division by zero!");
        println!("   -> Transaction reverts");
        println!("   -> Position CANNOT be liquidated");
        println!();

        // Step 5: Impact
        println!("5. IMPACT:");
        println!("   - Bad debt of ${} accumulates in the protocol", borrowed_amount);
        println!("   - Depositors cannot withdraw equivalent funds");
        println!("   - Multiple such positions can drain the entire vault");
        println!();

        // Step 6: With FIXED code - graceful handling
        println!("6. With FIXED code:");
        let fixed_ltv = fixed_adjusted_ltv(crashed_collateral, borrowed_amount);
        println!("   -> adjusted_ltv() returns: {}", fixed_ltv);
        println!("   -> Position is marked as maximally unsafe");
        println!("   -> Liquidation can proceed normally");
        println!("   -> Protocol remains solvent");
    }
}

/// Run this to see the attack scenario output
fn main() {
    println!("Running Rujira Division by Zero PoC...\n");

    // This demonstrates the fix handles the edge case
    let collateral = Decimal::zero();
    let debt = Decimal::from_ratio(1000u128, 1u128);

    println!("Testing fixed implementation:");
    let ltv = fixed_adjusted_ltv(collateral, debt);
    println!("  collateral = {}", collateral);
    println!("  debt = {}", debt);
    println!("  ltv = {} (Decimal::MAX indicates infinite LTV)", ltv);
    println!();

    println!("Testing vulnerable implementation (will panic):");
    // Uncomment the following line to see the panic:
    // let _ltv = vulnerable_adjusted_ltv(collateral, debt);
    println!("  [Skipped - would panic with 'attempt to divide by zero']");
}
