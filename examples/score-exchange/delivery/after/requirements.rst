.. _DEFAULTS:

Default value lookup
====================

.. feat_req:: Default values
   :id: feat_req__persistency__default_values
   :reqtype: Functional
   :security: NO
   :safety: ASIL_B
   :derived_from: stkh_req__storage__key_value_store[version==1], stkh_req__storage__safe[version==1]
   :satisfied_by: feat__persistency[version==1]
   :status: valid
   :version: 1
   :valid_from: v1.0.0

   The Persistency shall support predefined default values for keys.

.. feat_req:: Retrieval of default values
   :id: feat_req__persistency__default_value_get
   :reqtype: Functional
   :security: NO
   :safety: ASIL_B
   :derived_from: stkh_req__storage__key_value_store[version==1], stkh_req__storage__safe[version==1]
   :satisfied_by: feat__persistency[version==1]
   :status: valid
   :version: 1
   :valid_from: v1.0.0

   The Persistency shall support retrieval of the default value associated with a key.

.. feat_req:: Read a setting
   :id: SUP_DEFAULT
   :derived_from: feat_req__persistency__default_value_get

   The adapter shall return the written value when present, otherwise the predefined default or, if neither exists, no value.
