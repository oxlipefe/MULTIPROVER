//! La segunda dimensión de gas (EIP-8037): lo que cuesta **crear estado**.
//!
//! Se paga primero de un reservorio propio —el gas de la tx por encima del tope
//! de ejecución— y, cuando se vacía, del gas de ejecución. Ese desborde (*spill*)
//! se anota: si el estado no llega a existir (revert, halt, slot vuelto a cero),
//! el gas vuelve a la bolsa de la que salió, la última cobrada primero.
//!
//! Antes de Amsterdam nadie lo cobra: queda en cero y no cambia ningún resultado.

use crate::gas::Gas;
use crate::result::Halt;

/// El medidor de gas de estado de un frame. Siempre opera junto al [`Gas`] del
/// mismo frame, que es quien absorbe el desborde.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StateGas {
    /// Lo que queda en el reservorio.
    left: u64,
    /// El nivel al que vuelve el reservorio si el frame falla.
    baseline: u64,
    /// Gas de ejecución gastado en estado y todavía reclamable.
    spilled: u64,
    /// Desborde que un fallo del frame ya no devuelve (ver [`Self::commit`]).
    committed_spill: u64,
}

impl StateGas {
    /// El medidor de un frame que arranca con `reservoir` disponible.
    #[must_use]
    pub fn new(reservoir: u64) -> Self {
        Self {
            left: reservoir,
            baseline: reservoir,
            spilled: 0,
            committed_spill: 0,
        }
    }

    #[must_use]
    pub fn left(&self) -> u64 {
        self.left
    }

    /// Cobra `amount`: del reservorio, y lo que falte de `gas`.
    ///
    /// # Errors
    /// `OutOfGas` si las dos bolsas juntas no alcanzan; ninguna se toca.
    pub fn charge(&mut self, gas: &mut Gas, amount: u64) -> Result<(), Halt> {
        let from_gas = amount.saturating_sub(self.left);
        let spilled = self.spilled.checked_add(from_gas).ok_or(Halt::OutOfGas)?;
        gas.consume(from_gas)?;
        self.left = self.left.saturating_sub(amount);
        self.spilled = spilled;
        Ok(())
    }

    /// Devuelve `amount` cobrado antes: primero al gas de ejecución hasta cubrir
    /// el desborde pendiente, el resto al reservorio.
    pub fn credit(&mut self, gas: &mut Gas, amount: u64) {
        let to_gas = amount.min(self.spilled);
        gas.restore(to_gas);
        self.spilled = self.spilled.saturating_sub(to_gas);
        self.left = self.left.saturating_add(amount.saturating_sub(to_gas));
    }

    /// Marca lo gastado hasta acá como definitivo. Lo usan las autorizaciones de
    /// EIP-7702: sobreviven a un fallo del código, así que su estado no se
    /// devuelve con él.
    pub fn commit(&mut self) {
        self.committed_spill = self.committed_spill.saturating_add(self.spilled);
        self.spilled = 0;
        self.baseline = self.left;
    }

    /// El frame falló: el estado que creó no existe y su gas vuelve.
    pub fn roll_back(&mut self, gas: &mut Gas) {
        gas.restore(self.spilled);
        self.spilled = 0;
        self.left = self.baseline;
    }

    /// Como [`Self::roll_back`], pero deshace también lo confirmado: para un fallo
    /// anterior a correr código, que revierte incluso las autorizaciones.
    pub fn roll_back_to_entry(&mut self, gas: &mut Gas, reservoir: u64) {
        gas.restore(self.spilled.saturating_add(self.committed_spill));
        *self = Self::new(reservoir);
    }

    /// Vacía el reservorio para dárselo ENTERO a un sub-frame: la regla de 63/64
    /// es del gas de ejecución y no aplica acá.
    pub fn drain(&mut self) -> u64 {
        core::mem::take(&mut self.left)
    }

    /// Absorbe el medidor de un sub-frame terminado.
    ///
    /// En éxito, el reservorio paga el desborde que siga pendiente: un refund
    /// pudo caer en un frame distinto del que pagó, y recién acá la deuda y el
    /// crédito están en el mismo medidor. Un hijo que falló ya devolvió lo suyo.
    pub fn absorb(&mut self, gas: &mut Gas, child: &Self, succeeded: bool) {
        self.left = self.left.saturating_add(child.left);
        self.spilled = self.spilled.saturating_add(child.spilled);
        if succeeded {
            let repaid = self.left.min(self.spilled);
            gas.restore(repaid);
            self.left = self.left.saturating_sub(repaid);
            self.spilled = self.spilled.saturating_sub(repaid);
        }
    }

    /// Gas de estado neto desde que se otorgó `reservoir`. Los refunds pueden
    /// superar a los cobros; el neto negativo cuenta como cero.
    #[must_use]
    pub fn used_since(&self, reservoir: u64) -> u64 {
        reservoir
            .saturating_add(self.spilled)
            .saturating_add(self.committed_spill)
            .saturating_sub(self.left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(gas restante, reservorio)`: las dos bolsas que ve el protocolo.
    fn pools(gas: &Gas, state: &StateGas) -> (u64, u64) {
        (gas.remaining(), state.left())
    }

    #[test]
    fn a_charge_empties_the_reservoir_before_touching_execution_gas() {
        let (mut gas, mut state) = (Gas::new(100), StateGas::new(50));
        assert_eq!(state.charge(&mut gas, 50), Ok(()));
        assert_eq!(pools(&gas, &state), (100, 0));
        assert_eq!(state.charge(&mut gas, 1), Ok(()));
        assert_eq!(pools(&gas, &state), (99, 0));
        assert_eq!(state.used_since(50), 51);
    }

    #[test]
    fn both_pools_together_are_the_exact_limit_and_a_failed_charge_takes_nothing() {
        let (mut gas, mut state) = (Gas::new(100), StateGas::new(50));
        assert_eq!(state.charge(&mut gas, 151), Err(Halt::OutOfGas));
        assert_eq!(state.charge(&mut gas, u64::MAX), Err(Halt::OutOfGas));
        assert_eq!(pools(&gas, &state), (100, 50));
        assert_eq!(state.charge(&mut gas, 150), Ok(()));
        assert_eq!(pools(&gas, &state), (0, 0));
    }

    #[test]
    fn a_credit_returns_to_the_pool_charged_last() {
        let (mut gas, mut state) = (Gas::new(100), StateGas::new(50));
        assert_eq!(state.charge(&mut gas, 80), Ok(()));
        state.credit(&mut gas, 40);
        // 30 al desborde y 10 al reservorio.
        assert_eq!(pools(&gas, &state), (100, 10));
        assert_eq!(state.used_since(50), 40);
    }

    #[test]
    fn a_failed_frame_gets_everything_back_except_what_was_committed() {
        let (mut gas, mut state) = (Gas::new(100), StateGas::new(50));
        assert_eq!(state.charge(&mut gas, 60), Ok(()));
        state.commit();
        assert_eq!(state.charge(&mut gas, 5), Ok(()));
        state.roll_back(&mut gas);
        assert_eq!(pools(&gas, &state), (90, 0));
        assert_eq!(state.used_since(50), 60);
    }

    #[test]
    fn a_failure_before_dispatch_undoes_the_commit_too() {
        let (mut gas, mut state) = (Gas::new(100), StateGas::new(50));
        assert_eq!(state.charge(&mut gas, 60), Ok(()));
        state.commit();
        assert_eq!(state.charge(&mut gas, 5), Ok(()));
        state.roll_back_to_entry(&mut gas, 50);
        assert_eq!(pools(&gas, &state), (100, 50));
        assert_eq!(state.used_since(50), 0);
    }

    #[test]
    fn a_child_refund_repays_the_spill_of_its_parent_only_on_success() {
        for (succeeded, expected) in [(true, (100, 0)), (false, (70, 30))] {
            let (mut gas, mut state) = (Gas::new(100), StateGas::new(0));
            assert_eq!(state.charge(&mut gas, 30), Ok(()));
            // El hijo borra el slot que pagó el padre: su crédito no encuentra
            // desborde propio y cae en el reservorio.
            let mut child_gas = Gas::new(0);
            let mut child = StateGas::new(state.drain());
            child.credit(&mut child_gas, 30);
            state.absorb(&mut gas, &child, succeeded);
            assert_eq!(pools(&gas, &state), expected);
            assert_eq!(state.used_since(0), 0);
        }
    }

    #[test]
    fn refunds_above_the_charges_never_make_the_usage_negative() {
        let (mut gas, mut state) = (Gas::new(10), StateGas::new(5));
        state.credit(&mut gas, 7);
        assert_eq!(pools(&gas, &state), (10, 12));
        assert_eq!(state.used_since(5), 0);
    }
}
