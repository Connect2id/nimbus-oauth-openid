/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2023, Connect2id Ltd and contributors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard;


import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.ConditionalCombination;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorSchema;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * The standard policy operators schema.
 *
 * <p>Supports all standard OpenID Federation 1.0 policy operators:
 *
 * <ul>
 *     <li>{@link ValueOperator value}
 *     <li>{@link AddOperator add}
 *     <li>{@link DefaultOperator default}
 *     <li>{@link OneOfOperator one_of}
 *     <li>{@link SubsetOfOperator subset_of}
 *     <li>{@link SupersetOfOperator superset_of}
 *     <li>{@link EssentialOperator essential}
 * </ul>
 *
 * <p>To support additional policy operators extend the methods of this class.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class StandardOperators implements OperatorSchema {


	/**
	 * An instance of this class.
	 */
	public static StandardOperators INSTANCE = new StandardOperators();


	private static final List<OperatorName> NAMES_IN_PROCESSING_ORDER =
		Collections.unmodifiableList(
			Arrays.asList(
				ValueOperator.NAME,
				AddOperator.NAME,
				DefaultOperator.NAME,
				OneOfOperator.NAME,
				SubsetOfOperator.NAME,
				SupersetOfOperator.NAME,
				EssentialOperator.NAME));


	private static final Set<Pair<OperatorName, OperatorName>> UNCONDITIONAL_COMBINATIONS = Collections.unmodifiableSet(
                new HashSet<>(
                        Arrays.asList(
				// value + default allowed unconditionally
				new Pair<>(ValueOperator.NAME, DefaultOperator.NAME),
				// add + default allowed unconditionally
				new Pair<>(AddOperator.NAME, DefaultOperator.NAME),
                                // essential can be combined with any
                                new Pair<>(EssentialOperator.NAME, AddOperator.NAME),
                                new Pair<>(EssentialOperator.NAME, DefaultOperator.NAME),
                                new Pair<>(EssentialOperator.NAME, OneOfOperator.NAME),
                                new Pair<>(EssentialOperator.NAME, SubsetOfOperator.NAME),
                                new Pair<>(EssentialOperator.NAME, SupersetOfOperator.NAME),
                                new Pair<>(EssentialOperator.NAME, ValueOperator.NAME))));


	@Override
	public List<OperatorName> processingOrder() {
		return NAMES_IN_PROCESSING_ORDER;
	}


	@Override
	public Operator createForName(final OperatorName name) {

		if (ValueOperator.NAME.equals(name)) {
			return new ValueOperator();
		} else if (AddOperator.NAME.equals(name)) {
			return new AddOperator();
		} else if (DefaultOperator.NAME.equals(name)) {
			return new DefaultOperator();
		} else if (OneOfOperator.NAME.equals(name)) {
			return new OneOfOperator();
		} else if (SubsetOfOperator.NAME.equals(name)) {
			return new SubsetOfOperator();
		} else if (SupersetOfOperator.NAME.equals(name)) {
			return new SupersetOfOperator();
		} else if (EssentialOperator.NAME.equals(name)) {
			return new EssentialOperator();
		} else {
			return null;
		}
	}


	@Override
	public Set<Pair<OperatorName, OperatorName>> unconditionalCombinations() {
		return UNCONDITIONAL_COMBINATIONS;
	}


	/**
	 * Conditional {@code value} / {@code add} operator combination.
	 */
	static class Combination_Value_Add extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_Value_Add();


		private Combination_Value_Add() {
			super(ValueOperator.NAME, AddOperator.NAME);
		}


		@Override
		public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
			throws PolicyViolationException {
			ValueOperator value = Utils.getOperatorByType(o1, o2, ValueOperator.class);
			AddOperator add = Utils.getOperatorByType(o1, o2, AddOperator.class);
			// The "add" values MUST be a subset of the "subset_of" values
			if (Utils.isSubset(value.getConfiguredValue(), add.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("The value must be a subset of the values of add");
		}
	}


	/**
	 * Conditional {@code value} / {@code one_of} operator combination.
	 */
	static class Combination_Value_OneOf extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_Value_OneOf();


		private Combination_Value_OneOf() {
			super(ValueOperator.NAME, OneOfOperator.NAME);
		}


		@Override
		public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
			throws PolicyViolationException {
			ValueOperator value = Utils.getOperatorByType(o1, o2, ValueOperator.class);
			OneOfOperator oneOf = Utils.getOperatorByType(o1, o2, OneOfOperator.class);
			// The "value" MUST be among the "one_of" values
			if (oneOf.getConfiguredJSONArray().contains(value.getConfiguredValue())) {
				return;
			}
			throw new PolicyViolationException("The value must be among the one_of values");
		}
	}


	/**
	 * Conditional {@code value} / {@code subset_of} operator combination.
	 */
	static class Combination_Value_SubsetOf extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_Value_SubsetOf();


		private Combination_Value_SubsetOf() {
			super(ValueOperator.NAME, SubsetOfOperator.NAME);
		}


		@Override
		public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
			throws PolicyViolationException {
			ValueOperator value = Utils.getOperatorByType(o1, o2, ValueOperator.class);
			SubsetOfOperator subsetOf = Utils.getOperatorByType(o1, o2, SubsetOfOperator.class);
			// The "value" MUST be a subset of the "subset_of" values
			if (Utils.isSubset(value.getConfiguredValue(), subsetOf.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("The value must be a subset of the values of subset_of");
		}
	}


	/**
	 * Conditional {@code value} / {@code superset_of} operator combination.
	 */
	static class Combination_Value_SupersetOf extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_Value_SupersetOf();


		private Combination_Value_SupersetOf() {
			super(ValueOperator.NAME, SupersetOfOperator.NAME);
		}


		@Override
		public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
			throws PolicyViolationException {
			ValueOperator value = Utils.getOperatorByType(o1, o2, ValueOperator.class);
			SupersetOfOperator supersetOf = Utils.getOperatorByType(o1, o2, SupersetOfOperator.class);
			// The "value" MUST be a superset of the "superset_of" values
			if (Utils.isSuperset(value.getConfiguredValue(), supersetOf.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("The value must be a superset of the values of superset_of");
		}
	}


	/**
	 * Conditional {@code add} / {@code subset_of} operator combination.
	 */
	static class Combination_Add_SubsetOf extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_Add_SubsetOf();


		private Combination_Add_SubsetOf() {
			super(AddOperator.NAME, SubsetOfOperator.NAME);
		}

		@Override
		public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
			throws PolicyViolationException {
			AddOperator add = Utils.getOperatorByType(o1, o2, AddOperator.class);
			SubsetOfOperator subsetOf = Utils.getOperatorByType(o1, o2, SubsetOfOperator.class);
			// The values of "add" MUST be a subset of the values of "subset_of"
			if (Utils.isSubset(add.getConfiguredJSONArray(), subsetOf.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("The values of add must be a subset of the values of subset_of");
		}
	}


	/**
	 * Conditional {@code add} / {@code superset_of} operator combination.
	 */
	static class Combination_Add_SupersetOf extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_Add_SupersetOf();


		private Combination_Add_SupersetOf() {
			super(AddOperator.NAME, SupersetOfOperator.NAME);
		}


		@Override
		public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
			throws PolicyViolationException {
			AddOperator add = Utils.getOperatorByType(o1, o2, AddOperator.class);
			SupersetOfOperator supersetOf = Utils.getOperatorByType(o1, o2, SupersetOfOperator.class);
			// The values of "add" MUST be a superset of the values of "superset_of"
			if (Utils.isSuperset(add.getConfiguredJSONArray(), supersetOf.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("The values of add must be a superset of the values of superset_of");
		}
	}


	/**
	 * Conditional {@code default} / {@code one_of} operator combination.
	 */
	static class Combination_Default_OneOf extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_Default_OneOf();


		private Combination_Default_OneOf() {
			super(DefaultOperator.NAME, OneOfOperator.NAME);
		}


		@Override
		public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
			throws PolicyViolationException {
			DefaultOperator defaultOp = Utils.getOperatorByType(o1, o2, DefaultOperator.class);
			OneOfOperator oneOf = Utils.getOperatorByType(o1, o2, OneOfOperator.class);
			// The value of "default" MUST be among the "one_of" values
			if (oneOf.getConfiguredJSONArray().contains(defaultOp.getConfiguredValue())) {
				return;
			}
			throw new PolicyViolationException("The value of default MUST be among the one_of values");
		}
	}


	/**
	 * Conditional {@code default} / {@code subset_of} operator
	 * combination.
	 */
	static class Combination_Default_SubsetOf extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_Default_SubsetOf();


		private Combination_Default_SubsetOf() {
			super(DefaultOperator.NAME, SubsetOfOperator.NAME);
		}


		@Override
		public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
			throws PolicyViolationException {
			DefaultOperator defaultOp = Utils.getOperatorByType(o1, o2, DefaultOperator.class);
			SubsetOfOperator subsetOf = Utils.getOperatorByType(o1, o2, SubsetOfOperator.class);
			// The values of "default" MUST be subset of the values of "subset_of"
			if (Utils.isSubset(Utils.configuredOperatorValueToList(defaultOp.getConfiguredValue()), subsetOf.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("The values of default MUST be subset of the values of subset_of");
		}
	}


	/**
	 * Conditional {@code default} / {@code superset_of} operator
	 * combination.
	 */
	static class Combination_Default_SupersetOf extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_Default_SupersetOf();


		private Combination_Default_SupersetOf() {
			super(DefaultOperator.NAME, SupersetOfOperator.NAME);
		}


		@Override
		public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
			throws PolicyViolationException {
			DefaultOperator defaultOp = Utils.getOperatorByType(o1, o2, DefaultOperator.class);
			SupersetOfOperator supersetOf = Utils.getOperatorByType(o1, o2, SupersetOfOperator.class);
			// The values of "default" MUST be a superset of the values of "superset_of"
			if (Utils.isSuperset(Utils.configuredOperatorValueToList(defaultOp.getConfiguredValue()), supersetOf.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("The values of default MUST be a superset of the values of superset_of");
		}
	}


	/**
	 * Conditional {@code subset_of} / {@code superset_of} operator
	 * combination.
	 */
	static class Combination_SubsetOf_SupersetOf extends ConditionalCombination {


		public static final ConditionalCombination INSTANCE = new Combination_SubsetOf_SupersetOf();


		private Combination_SubsetOf_SupersetOf() {
			super(SubsetOfOperator.NAME, SupersetOfOperator.NAME);
		}


		@Override
		public void ensureCombinationIsAllowed(final Operator o1,final Operator o2)
			throws PolicyViolationException {
			SubsetOfOperator subsetOf = Utils.getOperatorByType(o1, o2, SubsetOfOperator.class);
			SupersetOfOperator supersetOf = Utils.getOperatorByType(o1, o2, SupersetOfOperator.class);
			// The values of "subset_of" MUST be a superset of the values of "superset_of"
			if (Utils.isSuperset(subsetOf.getConfiguredJSONArray(), supersetOf.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("The values of subset_of MUST be a superset of the values of superset_of");
		}
	}


	@Override
	public Set<ConditionalCombination> conditionalCombinations() {

		Set<ConditionalCombination> combinations = new HashSet<>();

		combinations.add(Combination_Value_Add.INSTANCE);
		combinations.add(Combination_Value_OneOf.INSTANCE);
		combinations.add(Combination_Value_SubsetOf.INSTANCE);
		combinations.add(Combination_Value_SupersetOf.INSTANCE);

		combinations.add(Combination_Add_SubsetOf.INSTANCE);
		combinations.add(Combination_Add_SupersetOf.INSTANCE);

		combinations.add(Combination_Default_OneOf.INSTANCE);
		combinations.add(Combination_Default_SubsetOf.INSTANCE);
		combinations.add(Combination_Default_SupersetOf.INSTANCE);

		combinations.add(Combination_SubsetOf_SupersetOf.INSTANCE);

		return Collections.unmodifiableSet(combinations);
	}
}
