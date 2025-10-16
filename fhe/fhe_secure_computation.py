def f(df_a, df_b):
  # df_a schema is {
  #     'name': pd.Series(dtype='encrypted_str'),
  #     'income_per_month': pd.Series(dtype='encrypted_uint32')
  #     'birthdate': pd.Series(dtype='encrypted_date')
  # }
  # df_b schema is {
  #     'name': pd.Series(dtype='encrypted_str'),
  #     'credit_risk': pd.Series(dtype='encrypted_uint4')
  # }
  df_join = df_a.align(df_b, join="inner", axis=1)
  df_filt = df_join.query("birthdate > 1992-01-01")
  classifier = SGDClassifier(fit_encrypted=True)
  classifier.fit(df_filt)
  return classifier.coef_