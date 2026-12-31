.. _ISOLETTE:

Thermostat decisions
====================


.. req:: Clear on initialization
   :id: REQ_MA_1
   :source: isolette/sysml/Monitor.sysml:465-471 (REQ-MA-1)
   :rationale: Discard any remembered alarm when starting.

   Emit off in Init, regardless of the previous command.

.. req:: Signal an excursion
   :id: REQ_MA_2
   :source: isolette/sysml/Monitor.sysml:473-482 (REQ-MA-2)
   :rationale: A reading beyond either limit needs attention independently of heat control.

   In Normal, emit on outside the closed alarm interval.

.. req:: Remember a boundary reading
   :id: REQ_MA_3
   :source: isolette/sysml/Monitor.sysml:484-499 (REQ-MA-3)
   :rationale: A sample that has only returned to the limit need not indicate recovery.

   In Normal, keep the previous alarm command when the sample equals either limit.
   This exercise represents temperature as whole degrees Celsius in signed
   32-bit integers. The lower alarm limit is 35 to 39 °C and the upper limit
   is 36 to 40 °C. The lower limit may equal the upper limit. An active alarm
   clears only at a reading strictly inside the interval. The dispatch proofs
   bound samples and ordered heater targets to −20 through 60 °C.

.. req:: Clear after recovery
   :id: REQ_MA_4
   :source: isolette/sysml/Monitor.sysml:501-512 (REQ-MA-4)
   :rationale: Retire the warning once the sample is inside both limits.

   In Normal, emit off strictly between the two alarm endpoints.

.. req:: Announce monitor failure
   :id: REQ_MA_5
   :source: isolette/sysml/Monitor.sysml:514-520 (REQ-MA-5)
   :rationale: A failed monitor cannot vouch for the measured temperature.

   Emit on in Failed, independently of the sample and heater.

.. req:: Start with no heat
   :id: REQ_MHS_1
   :source: isolette/sysml/Regulate.sysml:470-474 (REQ-MHS-1)
   :rationale: Avoid energizing the heater during initialization.

   Emit off in Init, even if the previous command requested heat.

.. req:: Request heat below target
   :id: REQ_MHS_2
   :source: isolette/sysml/Regulate.sysml:476-481 (REQ-MHS-2)
   :rationale: A cold chamber needs heat input.

   In Normal, emit on below the lower desired endpoint.

.. req:: Remove heat above target
   :id: REQ_MHS_3
   :source: isolette/sysml/Regulate.sysml:483-488 (REQ-MHS-3)
   :rationale: Continued heating would increase an excursion.

   In Normal, emit off above the upper desired endpoint.

.. req:: Hold heat within target
   :id: REQ_MHS_4
   :source: isolette/sysml/Regulate.sysml:490-498 (REQ-MHS-4)
   :rationale: Avoid switching on every sample inside the desired interval.

   In Normal, repeat the previous heater command throughout the closed desired interval.

.. req:: Stop heating on failure
   :id: REQ_MHS_5
   :source: isolette/sysml/Regulate.sysml:500-504 (REQ-MHS-5)
   :rationale: A failed regulator cannot judge when to stop heating.

   Emit off in Failed, even when the previous command was on.

.. hazard:: Temperature rises without a sustained warning
   :id: HAZ_HOT
   :controls: REQ_MA_2, REQ_MA_3, REQ_MA_4, REQ_MA_5, REQ_MHS_3, REQ_MHS_5

   An infant in an overheated chamber can suffer hyperthermia if heat stays
   on or the alarm clears too early. A wrong or invalid shared reading or a
   wrongly selected mode can defeat both decisions.

.. hazard:: Chamber cools without a heat request or warning
   :id: HAZ_COLD
   :controls: REQ_MA_2, REQ_MHS_2, REQ_MHS_4
   :contributing_causes: REQ_MHS_5

   An infant can suffer hypothermia when heat is lost and the chamber cools
   without warning. Switching the heater off on regulator failure contributes
   to this exposure. A wrong or invalid shared reading or wrong mode can mask it.

.. hazard:: A previous command persists during startup
   :id: HAZ_START
   :controls: REQ_MA_1, REQ_MHS_1

   An infant can overheat if a stale heater command persists through startup;
   a stale alarm can obscure whether there is a new warning. Choosing the
   wrong startup mode bypasses the reset. Neither channel checks the shared
   reading for error or invalid status when it enters normal operation.
