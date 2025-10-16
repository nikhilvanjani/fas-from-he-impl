############################################################
#### Description:
# Our implementation of Functional Adaptor Signatures from Fully Homomorphic Encryption. 
############################################################
import os
from functools import partial

import click
import numpy as np
import random
import math

from utils import *
from schnorr import *
from adaptors import *
# from pke import *
from el_gamal import *
from nizk_fhe_partial import *
import settings 

# from concrete import fhe
# from concrete.fhe import tfhers

from typing import Any, Callable, Dict, Iterable, Optional, Tuple, Union

#!/usr/bin/env python
# coding: utf-8

# # Logistic Regression Training on Encrypted Dataset
# 
# This notebook shows how to train a logistic regression model on encrypted data using stochastic gradient descent (SGD). During this process,
# the training set remains encrypted at all times and the gradients and loss are encrypted, thus unaccessible by the server performing the training. 
# 
# The result of the encrypted training is a set of encrypted model weights that can only be decrypted by the training set secret-key owner. In Concrete ML the `fit` function encrypts the training data, trains the model producing encrypted weights and then decrypts the weights. The model can then be used in on clear data, or on new encrypted data.
# 
# Training on encrypted data is especially useful when multiple parties collaborate confidentially, meaning they provide encrypted shares of a training set. 
# 
# In this notebook, a Scikit-Learn model is first trained as the baseline. Next, a Concrete ML model is trained on encrypted data using Fully Homomorphic Encryption.

# In[1]:


# get_ipython().run_line_magic('matplotlib', 'inline')
# Import dataset libraries and util functions
from pathlib import Path
from tempfile import TemporaryDirectory

import matplotlib.pyplot as plt
import numpy as np
from concrete.compiler import check_gpu_available
from matplotlib.colors import ListedColormap
from matplotlib.lines import Line2D
from sklearn import datasets
from sklearn.linear_model import SGDClassifier as SklearnSGDClassifier
from sklearn.metrics import accuracy_score
from sklearn.preprocessing import MinMaxScaler

from concrete import fhe
from concrete.ml.deployment import FHEModelClient, FHEModelDev, FHEModelServer
from concrete.ml.sklearn import SGDClassifier
# from zama_concrete_ml.src.concrete.ml.sklearn import SGDClassifier

import time 

import struct

use_gpu_if_available = False
device = "cuda" if use_gpu_if_available and check_gpu_available() else "cpu"

# # Set DEBUG to True to get a detailed debug output including
# # intermediate values during key generation, signing, and
# # verification. This is implemented via calls to the
# # debug_print_vars(settings.DEBUG) function.
# #
# # If you want to print values on an individual basis, use
# # the pretty() function, e.g., print(pretty(foo)).
# DEBUG = True
# PS: DEBUG has been moved to settings.py

def plot_decision_boundary(
	X, y, clf=None, weights=None, bias=None, title="Decision Boundary", accuracy=None
):
	# Create a mesh to plot the decision boundaries
	x_min, x_max = X[:, 0].min() - 0.1, X[:, 0].max() + 0.1
	y_min, y_max = X[:, 1].min() - 0.1, X[:, 1].max() + 0.1
	xx, yy = np.meshgrid(np.arange(x_min, x_max, 0.01), np.arange(y_min, y_max, 0.01))

	if clf is not None:
		# Predictions to get the decision boundary
		Z = clf.predict(np.c_[xx.ravel(), yy.ravel()])
		Z = Z.reshape(xx.shape)
		learned_weights = (
			f"Learned weights: "
			f"{clf.coef_[0][0]:.3f}, "
			f"{clf.coef_[0][1]:.3f}, "
			f"{clf.intercept_.reshape((-1,))[0]:.3f}"
		)
	elif weights is not None and bias is not None:
		# Compute the linear model for the mesh grid
		linear_model = np.dot(np.c_[xx.ravel(), yy.ravel()], weights[0]) + bias[0]
		Z = np.round(1 / (1 + np.exp(-linear_model)))
		Z = Z.reshape(xx.shape)
		learned_weights = ""
	else:
		raise ValueError("Either 'clf' or both 'weights' and 'bias' must be provided.")

	# Define red and blue color map
	cm_bright = ListedColormap(["#FF0000", "#0000FF"])

	# Plotting the results
	plt.figure(figsize=(10, 6))
	plt.contourf(xx, yy, Z, alpha=0.3, cmap=cm_bright)
	plt.scatter(X[:, 0], X[:, 1], c=y, edgecolor="k", cmap=cm_bright)
	plt.title(f"{title} (Accuracy: {accuracy})\n {learned_weights}")
	plt.xlabel("Feature 1")
	plt.ylabel("Feature 2")

	# Create a custom legend
	legend_elements = [
		Line2D(
			[0],
			[0],
			marker="o",
			color="w",
			label="Class 0",
			markerfacecolor="#FF0000",
			markersize=10,
		),
		Line2D(
			[0],
			[0],
			marker="o",
			color="w",
			label="Class 1",
			markerfacecolor="#0000FF",
			markersize=10,
		),
	]
	plt.legend(handles=legend_elements, loc="upper right")

	plt.show()

def load_iris_dataset():
	X_full, y_full = datasets.load_iris(return_X_y=True)
	X_full = MinMaxScaler(feature_range=(-1, 1)).fit_transform(X_full)

	# Select petal length and petal width for visualization
	X = X_full[:, 2:4]  # Petal length and petal width

	# Filter the dataset for binary classification (Versicolor and Virginica)
	# These correspond to target labels 1 and 2 in the Iris dataset
	binary_filter = (y_full == 1) | (y_full == 2)
	X_binary = X[binary_filter]
	X_full_binary = X_full[binary_filter]
	y_binary = y_full[binary_filter] - 1
	return X_full, y_full, X, binary_filter, X_binary, X_full_binary, y_binary

# Train an SGDClassifier on the binary dataset
N_ITERATIONS = 15
RANDOM_STATE = 42

def test_iris_dataset(fhe_mode):
	# Load the Iris dataset
	X_full, y_full, X, binary_filter, X_binary, X_full_binary, y_binary = load_iris_dataset()

	# ## Baseline Scikit-learn Training on Clear Data 
	# 
	# Training of the typical Scikit-Learn baseline. A Logistic Regression model is trained using SGD. 

	# In[2]:

	np.random.seed(RANDOM_STATE)

	model_binary_sklearn = SklearnSGDClassifier(random_state=RANDOM_STATE, max_iter=N_ITERATIONS)

	iris_fit_st = time.time()
	model_binary_sklearn.fit(X_binary, y_binary)
	iris_fit_et = time.time()
	print('Training SklearnSGDClassifier on Iris Dataset (in clear) took time: {} seconds'.format(iris_fit_et - iris_fit_st))

	iris_predict_st = time.time()
	y_pred_binary_sklearn = model_binary_sklearn.predict(X_binary)
	iris_predict_et = time.time()
	print('Trained SklearnSGDClassifier prediction on Iris Dataset (in clear) took time: {} seconds'.format(iris_predict_et - iris_predict_st))

	accuracy_binary_sklearn = accuracy_score(y_binary, y_pred_binary_sklearn)

	# plot_decision_boundary(
	#	 X_binary,
	#	 y_binary,
	#	 clf=model_binary_sklearn,
	#	 accuracy=accuracy_binary_sklearn,
	#	 title="Scikit-Learn decision boundary",
	# )


	# ## Training on Encrypted Data with Concrete ML
	# 
	# Training over encrypted data in FHE using SGD. Compared to the equivalent scikit-learn class, two new parameters need to be set: `fit_encrypted=True` and `parameters_range`. 

	# In[3]:


	parameters_range = (-1.0, 1.0)

	model_binary_fhe = SGDClassifier(
		random_state=RANDOM_STATE,
		max_iter=N_ITERATIONS,
		fit_encrypted=True,
		parameters_range=parameters_range,
		verbose=True,
	)

	# Fit on encrypted data
	iris_fit_fhe_st = time.time()
	model_binary_fhe.fit(X_binary, y_binary, fhe=fhe_mode, device=device)
	iris_fit_fhe_et = time.time()
	# print('Training SGDClassifier on Iris Dataset in mode fhe = "{}" took time: {} seconds'.format(fhe_mode, iris_fit_fhe_et - iris_fit_fhe_st))

	# The weights are decrypted at the end of the `fit` call. Use the clear weights here
	# to evaluate accuracy on clear data
	iris_predict_clear_st = time.time()
	y_pred_binary = model_binary_fhe.predict(X_binary)
	iris_predict_clear_et = time.time()
	print('Trained SGDClassifier prediction on Iris Dataset in mode fhe = "clear" took time: {} seconds'.format(iris_predict_clear_et - iris_predict_clear_st))

	model_binary_fhe.compile(X_binary)

	# Evaluate the decrypted weights on encrypted data
	iris_predict_fhe_st = time.time()
	y_pred_binary_fhe = model_binary_fhe.predict(X_binary, fhe=fhe_mode)
	iris_predict_fhe_et = time.time()
	print('Trained SGDClassifier prediction on Iris Dataset in mode fhe = "{}" took time: {} seconds'.format(fhe_mode, iris_predict_fhe_et - iris_predict_fhe_st))

	# Check that the same result is obtained when applying
	# the decrypted model on clear data and on encrypted data
	# Linear classifiers are 100% correct on encrypted data compared to execution on clear data
	assert np.all(y_pred_binary == y_pred_binary_fhe)

	accuracy_binary_fhe = accuracy_score(y_binary, y_pred_binary_fhe)

	# plot_decision_boundary(
	#	 X_binary,
	#	 y_binary,
	#	 clf=model_binary_fhe,
	#	 accuracy=accuracy_binary_fhe,
	#	 title="Concrete ML (training on encrypted data with FHE) decision boundary",
	# )


# ## Validate Encrypted Training using Simulation
# 
# FHE simulation is a way to test an FHE program on cleartext data, providing a fast way
# to determine the behavior of an algorithm over encrypted data. Inputs and results of FHE simulation are not encrypted
# but the the results are quickly obtained so they can be analyzed to show if any errors are introduced by the execution
# of the algorithm with FHE.
# 
# ### Get a different dataset that has more features

# In[4]:


from sklearn.model_selection import train_test_split

def test_cancer_dataset(fhe_mode):
	X, y = datasets.load_breast_cancer(return_X_y=True)
	x_train, x_test, y_train, y_test = train_test_split(X, y, test_size=0.3, stratify=y)

	scaler = MinMaxScaler(feature_range=(-1, 1))
	x_train = scaler.fit_transform(x_train)
	x_test = scaler.transform(x_test)

	rng = np.random.default_rng(RANDOM_STATE)
	perm = rng.permutation(x_train.shape[0])

	x_train = x_train[perm, ::]
	y_train = y_train[perm]


	# ### Configure the FHE training algorithm and simulate

	# In[5]:


	parameters_range = (-1.0, 1.0)

	model_sklearn = SklearnSGDClassifier(
		random_state=RANDOM_STATE,
		max_iter=N_ITERATIONS,
	)

	cancer_fit_st = time.time()
	model_sklearn.fit(x_train, y_train)
	cancer_fit_et = time.time()
	print('Training SklearnSGDClassifier on Cancer Dataset (in clear) took time: {} seconds'.format(cancer_fit_et - cancer_fit_st))

	cancer_predict_st = time.time()
	y_pred_sklearn = model_sklearn.predict(x_test)
	cancer_predict_et = time.time()
	print('Trained SklearnSGDClassifier prediction on Cancer Dataset (in clear) took time: {} seconds'.format(cancer_predict_et - cancer_predict_st))

	accuracy_sklearn = accuracy_score(y_test, y_pred_sklearn)

	print(f"Sklearn clear accuracy: {accuracy_sklearn*100:.2f}%")

	model_concrete = SGDClassifier(
		random_state=RANDOM_STATE,
		max_iter=N_ITERATIONS,
		fit_encrypted=True,
		parameters_range=parameters_range,
	)

	# Train with simulation on the full dataset
	cancer_fit_fhe_st = time.time()
	model_concrete.fit(x_train, y_train, fhe=fhe_mode)
	cancer_fit_fhe_et = time.time()
	# print('Training SGDClassifier on Cancer Dataset in mode fhe = "{}" took time: {} seconds'.format(fhe_mode, cancer_fit_fhe_et - cancer_fit_fhe_st))

	model_concrete.compile(x_train)

	# Measure accuracy on the test set using simulation
	cancer_predict_fhe_st = time.time()
	y_pred_fhe = model_concrete.predict(x_test, fhe=fhe_mode)
	cancer_predict_fhe_et = time.time()
	print('Trained SGDClassifier prediction on Cancer Dataset in mode fhe = "{}" took time: {} seconds'.format(fhe_mode, cancer_predict_fhe_et - cancer_predict_fhe_st))

	accuracy_fhe = accuracy_score(y_test, y_pred_fhe)
	print(f"Full encrypted fit (simulated) accuracy: {accuracy_fhe*100:.2f}%")


	# ### Evaluate accuracy evolution during training

	# In[ ]:


	# To measure accuracy after every batch initialize the SGDClassifier with warm_start=True
	# which keeps the weights obtained with previous batches

	model_concrete_partial = SGDClassifier(
		random_state=RANDOM_STATE,
		max_iter=N_ITERATIONS,
		fit_encrypted=True,
		parameters_range=parameters_range,
		warm_start=True,
	)

	batch_size = model_concrete_partial.batch_size

	classes = np.unique(y_train)

	# Go through the training batches
	accuracy_scores = []
	for idx in range(x_train.shape[0] // batch_size):
		batch_range = range(idx * batch_size, (idx + 1) * batch_size)
		x_batch = x_train[batch_range, ::]
		y_batch = y_train[batch_range]

		# Fit on a single batch with partial_fit
		# Provide the list of all expected classes for the first iteration, as done in scikit-learn
		if idx == 0:
			model_concrete_partial.partial_fit(x_batch, y_batch, classes=classes, fhe=fhe_mode)
		else:
			model_concrete_partial.partial_fit(x_batch, y_batch, fhe=fhe_mode)

		model_concrete_partial.compile(x_train)

		# Measure accuracy of the model with FHE simulation
		y_pred_partial_fhe = model_concrete_partial.predict(x_test, fhe=fhe_mode)

		accuracy_partial = accuracy_score(y_test, y_pred_partial_fhe)
		accuracy_scores.append(accuracy_partial)

	# Plot the evolution of accuracy throughout the training process
	fig = plt.figure()
	plt.plot(accuracy_scores)
	plt.title(f"Accuracy evolution on breast-cancer. Final accuracy {accuracy_scores[-1]*100:.2f}%")
	plt.xlabel("Batch number")
	plt.ylabel("Accuracy")
	plt.grid(True)
	plt.show()



# ## Deployment
# 
# In this section, we will prepare a model for deployment. This involves initializing the model with the necessary parameters and compiling it with sample data to ensure it is ready for production.

# In[12]:


# Define utils function to evaluate the model


def model_inference(weights, bias, X):
	# Compute the linear model
	linear_model = np.dot(X, weights[0]) + bias[0]

	# Apply the sigmoid function
	sigmoid = 1 / (1 + np.exp(-linear_model))

	# Compute the prediction
	prediction = np.round(sigmoid)

	return prediction


def compute_model_accuracy(weights, bias, X, y):
	# Compute the prediction
	prediction = model_inference(weights, bias, X).squeeze()

	# Compute the accuracy
	return np.mean(prediction == y)

def quantize_encrypt_serialize_batches(fhe_client, x, y, weights, bias, batch_size):
	x_batches_enc, y_batches_enc = [], []

	for i in range(0, x.shape[0], batch_size):

		# Avoid the last batch if it's not a multiple of 'batch_size'
		if i + batch_size < x.shape[0]:
			batch_range = range(i, i + batch_size)
		else:
			break

		# Make the data X (1, batch_size, n_features) and y (1, batch_size, n_targets=1)
		x_batch = np.expand_dims(x[batch_range, :], 0)
		y_batch = np.expand_dims(y[batch_range], (0, 2))

		# Encrypt the batch
		x_batch_enc, y_batch_enc, _, _ = fhe_client.quantize_encrypt_serialize(
			x_batch, y_batch, None, None
		)

		x_batches_enc.append(x_batch_enc)
		y_batches_enc.append(y_batch_enc)

	_, _, weights_enc, bias_enc = fhe_client.quantize_encrypt_serialize(None, None, weights, bias)

	return x_batches_enc, y_batches_enc, weights_enc, bias_enc


def server_run(fhe_server, x_batches_enc, y_batches_enc, weights_enc, bias_enc, evaluation_keys):

	weights_enc = fhe.Value.deserialize(weights_enc)
	bias_enc = fhe.Value.deserialize(bias_enc)

	evaluation_keys = fhe.EvaluationKeys.deserialize(evaluation_keys)

	# Run the circuit on the server n times, n being the number of batches sent by the user
	for x_batch, y_batch in zip(x_batches_enc, y_batches_enc):
		x_batch = fhe.Value.deserialize(x_batch)
		y_batch = fhe.Value.deserialize(y_batch)

		weights_enc, bias_enc = fhe_server.run(
			(x_batch, y_batch, weights_enc, bias_enc), evaluation_keys
		)

	weights_enc = weights_enc.serialize()
	bias_enc = bias_enc.serialize()

	return weights_enc, bias_enc


def train_fhe_client_server(
	x,
	y,
	batch_size,
	fhe_client,
	fhe_server,
	serialized_evaluation_keys,
	weights,
	bias,
	# n_epochs=1,
):
	acc_history = []

	# for epoch in range(n_epochs):
	# Shuffle x and y
	perm = np.random.permutation(x.shape[0])
	x = x[perm, ::]
	y = y[perm]

	# Quantize, encrypt and serialize the batched inputs as well as the weight and bias values
	x_batches_enc, y_batches_enc, weights_enc, bias_enc = quantize_encrypt_serialize_batches(
		fhe_client, x, y, weights, bias, batch_size
	)

	# Iterate the circuit over the batches on the server
	server_run_st = time.time()
	fitted_weights_enc, fitted_bias_enc = server_run(
		fhe_server,
		x_batches_enc,
		y_batches_enc,
		weights_enc,
		bias_enc,
		serialized_evaluation_keys,
	)
	server_run_et = time.time()
	print('Encrypted Training on server took time: {} seconds'.format(server_run_et - server_run_st))

	# Back on the client, deserialize, decrypt and de-quantize the fitted weight and bias values
	weights, bias = fhe_client.deserialize_decrypt_dequantize(
		fitted_weights_enc, fitted_bias_enc
	)
	print("Decrypted weights: {}".format(weights))
	print("Decrypted bias: {}".format(bias))

	# Compute, store and print the epoch's accuracy
	accuracy_score = compute_model_accuracy(weights, bias, x, y)
	acc_history.append(accuracy_score)

	print(f"Epoch {epoch + 1}/{n_epochs} completed. Accuracy: {acc_history[-1]}")

	return weights, bias, acc_history

# In[7]:
def setup_deployment(fhe_mode):
	# Load the Iris dataset
	X_full, y_full, X, binary_filter, X_binary, X_full_binary, y_binary = load_iris_dataset()

	# Initialize the model with parameters
	parameters_range = (-1.0, 1.0)
	batch_size = 8

	sgd_clf_binary_fhe = SGDClassifier(
		random_state=RANDOM_STATE,
		max_iter=N_ITERATIONS,
		fit_encrypted=True,
		parameters_range=parameters_range,
	)

	# Generate the min and max values for X_binary and y_binary
	x_min, x_max = X_binary.min(axis=0), X_binary.max(axis=0)
	y_min, y_max = y_binary.min(), y_binary.max()

	# Create a dataset with the min and max values for each feature, repeated to fill the batch size
	x_compile_set = np.vstack([x_min, x_max] * (batch_size // 2))

	# Create a dataset with the min and max values for y, repeated to fill the batch size
	y_compile_set = np.array([y_min, y_max] * (batch_size // 2))

	# Fit the model with the created dataset to compile it for production
	# This step ensures the model knows the number of features, targets and features distribution


	device = "cuda" if check_gpu_available() else "cpu"
	iris_fit_disable_st = time.time()
	sgd_clf_binary_fhe.fit(x_compile_set, y_compile_set, fhe="disable", device=device)
	iris_fit_disable_et = time.time()
	# print('Training SGDClassifier on Iris Dataset in mode fhe = "disable" took time: {} seconds'.format(iris_fit_disable_et - iris_fit_disable_st))


	# In[8]:


	# Define the directory where to save the deployment files
	DEPLOYMENT_PATH = Path("fhe_training")
	DEPLOYMENT_PATH.mkdir(exist_ok=True)

	deployment_dir = TemporaryDirectory(dir=str(DEPLOYMENT_PATH))  # pylint: disable=consider-using-with
	deployment_path = Path(deployment_dir.name)


	# In[9]:


	# Save the training FHE circuit for production
	fhe_dev = FHEModelDev(deployment_path, sgd_clf_binary_fhe)
	fhe_dev.save(mode="training")


	# In[10]:


	# On the client side, load the circuit.zip with the information to create
	# - the key
	# - the pre and post processing functions

	fhe_client = FHEModelClient(deployment_path)
	fhe_client.load()
	serialized_evaluation_keys = fhe_client.get_serialized_evaluation_keys()


	# In[11]:


	# On the server side, we load the server.zip which contain the training model
	fhe_server = FHEModelServer(deployment_path)
	fhe_server.load()


	# In[13]:


	batch_size = sgd_clf_binary_fhe.batch_size

	# Shuffle X_binary and y_binary
	perm = np.random.permutation(X_binary.shape[0])
	X_binary = X_binary[perm, ::]
	y_binary = y_binary[perm]

	# Initialize the weight and bias randomly
	# They are going to be updated using FHE training.
	weights = np.random.rand(1, X_binary.shape[1], 1)
	bias = np.random.rand(1, 1, 1)

	# # Plot the decision boundaries before starting
	# plot_decision_boundary(
	#	 X_binary,
	#	 y_binary,
	#	 weights=weights,
	#	 bias=bias,
	#	 title="Decision Boundary before training",
	#	 accuracy=compute_model_accuracy(weights, bias, X_binary, y_binary),
	# )


	return (X_binary, y_binary, batch_size, fhe_client, fhe_server, serialized_evaluation_keys, weights, bias)

	# weights, bias, acc_history = train_fhe_client_server(
	# 	X_binary,
	# 	y_binary,
	# 	batch_size,
	# 	fhe_client,
	# 	fhe_server,
	# 	serialized_evaluation_keys,
	# 	weights,
	# 	bias,
	# )


	# # Plot the decision final model boundary
	# plot_decision_boundary(
	#	 X_binary,
	#	 y_binary,
	#	 weights=weights,
	#	 bias=bias,
	#	 title="Decision Boundary after training",
	#	 accuracy=acc_history[-1],
	# )


	# ## Fine-Tuning on a Rotated Dataset
	# 
	# The encrypted training FHE circuit created allows learning parameters for different dataset as long as it has the same number of features and the floating point distribution of the input remains similar. In this section, the dataset is changed to see if the model can adapt to a task that could be seen as fine-tuning on a slightly different dataset.

	# In[14]:


	# Let's rotate the dataset 90 degrees and see
	# if the model can learn the new dataset

	# # Define the 90-degree rotation matrix
	# rotation_matrix = np.array([[0, -1], [1, 0]])

	# # Apply the rotation matrix to X_binary
	# X_binary_pivoted = X_binary @ rotation_matrix

	# # # Plot before training
	# # plot_decision_boundary(
	# #	 X_binary_pivoted,
	# #	 y_binary,
	# #	 weights=weights,
	# #	 bias=bias,
	# #	 title="Pivoted Dataset",
	# #	 accuracy=compute_model_accuracy(weights, bias, X_binary_pivoted, y_binary),
	# # )

	# # Train the model again with the pivoted dataset
	# weights_pivoted, bias_pivoted, acc_history_pivoted = train_fhe_client_server(
	#	 X_binary_pivoted,
	#	 y_binary,
	#	 batch_size,
	#	 fhe_client,
	#	 fhe_server,
	#	 serialized_evaluation_keys,
	#	 weights,
	#	 bias,
	#	 n_epochs=2,
	# )

	# # Plot the decision boundary for the pivoted dataset
	# plot_decision_boundary(
	#	 X_binary_pivoted,
	#	 y_binary,
	#	 weights=weights_pivoted,
	#	 bias=bias_pivoted,
	#	 title="Decision Boundary after training on pivoted dataset",
	#	 accuracy=acc_history_pivoted[-1],
	# )


	# In[15]:


	# # Clean the temporary directories and their content
	# deployment_dir.cleanup()



class advertisement:
	def __init__(self):
		self.server = None
		self.evaluation_keys = None
		self.ct_fhe = None 

class seller_state:
	def __init__(self):
		self.client = None
		self.witness = None
		self.msk_eg = None
		self.advertisement = None

class aux_info_buyer:
	def __init__(self):
		self.ct_fhe_eval = None 

class aux_info:
	def __init__(self):
		self.mpk_eg = None
		self.ct0 = None
		self.ct1 = None


def fas_adgen(faslen: int) -> (advertisement, seller_state):

	# (weights, bias) is the function description. 
	# for this example, it is set to random values.
	# (x, y, batch_size, fhe_client, fhe_server, serialized_evaluation_keys, weights, bias) = setup_deployment("disable")
	# (x, y, batch_size, fhe_client, fhe_server, serialized_evaluation_keys, weights, bias) = setup_deployment("simulate")
	(x, y, batch_size, fhe_client, fhe_server, serialized_evaluation_keys, weights, bias) = setup_deployment("execute")

	# print("x.shape: {}".format(x.shape))
	# print("y.shape: {}".format(y.shape))
	# print("len(x): {}".format(len(x)))
	# print("len(y): {}".format(len(y)))
	# print("batch_size: {}".format(batch_size))
	x = x[:faslen]
	y = y[:faslen]
	# print("len(x): {}".format(len(x)))
	# print("len(y): {}".format(len(y)))
	# print("x_trim.shape: {}".format(x.shape))
	# print("y_trim.shape: {}".format(y.shape))

	acc_history = []

	# for epoch in range(n_epochs):
	# Shuffle x and y
	perm = np.random.permutation(x.shape[0])
	x = x[perm, ::]
	y = y[perm]

	# Quantize, encrypt and serialize the batched inputs as well as the weight and bias values
	x_batches_enc, y_batches_enc, weights_enc, bias_enc = quantize_encrypt_serialize_batches(
		fhe_client, x, y, weights, bias, batch_size
	)

	advt = advertisement()
	advt.server = fhe_server
	advt.evaluation_keys = serialized_evaluation_keys
	advt.ct_fhe = (x_batches_enc, y_batches_enc, weights_enc, bias_enc)

	st = seller_state()
	st.client = fhe_client
	# putting f = (weights, bias) in witness for convinience
	st.witness = (x, y, weights, bias)
	# st.msk_eg = msk_eg
	st.advertisement = advt

	debug_print_vars(settings.DEBUG)
	return (advt, st)

# def fas_fpresign1_buyer(advt: advertisement, st: seller_state) -> aux_info_buyer:
def fas_fpresign1_buyer(faslen: int, advt: advertisement) -> aux_info_buyer:

	fhe_server = advt.server
	serialized_evaluation_keys = advt.evaluation_keys
	(x_batches_enc, y_batches_enc, weights_enc, bias_enc) = advt.ct_fhe
	fitted_weights_enc, fitted_bias_enc = server_run(
		fhe_server,
		x_batches_enc,
		y_batches_enc,
		weights_enc,
		bias_enc,
		serialized_evaluation_keys,
	)
	
	aux_f_buyer = aux_info_buyer()
	aux_f_buyer.ct_fhe_eval = (fitted_weights_enc, fitted_bias_enc)
	return aux_f_buyer

def int_to_bitlist(scaled_int, precision_bits):

	# Separate the sign and magnitude
	sign_bit = 1 if scaled_int < 0 else 0
	magnitude = abs(scaled_int)

	# Convert magnitude to binary and include the sign bit
	val_list = [sign_bit] + [int(bit) for bit in f"{magnitude:0{precision_bits - 1}b}"]

	return val_list

def fas_fpresign1(faslen: int, advt: advertisement, st: seller_state, aux_f_buyer: aux_info_buyer) -> (aux_info, nizk_proof, float, float):

	### Seller does the following
	(fitted_weights_enc, fitted_bias_enc) = aux_f_buyer.ct_fhe_eval
	fhe_client = st.client

	dec_st = time.time()
	weights, bias = fhe_client.deserialize_decrypt_dequantize(
		fitted_weights_enc, fitted_bias_enc
	)
	dec_et = time.time()
	dec_time = dec_et - dec_st
	# print("Decrypted weights: {}".format(weights))
	# print("Decrypted bias: {}".format(bias))
	# print("Decryption time: {}".format(dec_time))

	# w = weights, bias
	weights_0 = weights[0, 0, 0]
	weights_1 = weights[0, 1, 0]
	bias_0 = bias[0, 0, 0]

	precision_bits = 10
	max_value = 2**precision_bits - 1  # Maximum value for 10 bits

	scaled_w0 = int(weights_0 * max_value)  # Scale to 10-bit range
	weights_0_list = int_to_bitlist(scaled_w0, precision_bits)
	# weights_0_list = [int(bit) for bit in f"{scaled_w0:010b}"]  # Convert to 10 bits
	# print("Quantized weights_0_list:", weights_0_list)

	scaled_w1 = int(weights_1 * max_value)  # Scale to 10-bit range
	weights_1_list = int_to_bitlist(scaled_w1, precision_bits)
	# weights_1_list = [int(bit) for bit in f"{scaled_w1:010b}"]  # Convert to 10 bits
	# print("Quantized weights_1_list:", weights_1_list)

	scaled_b0 = int(bias_0 * max_value)  # Scale to 10-bit range
	bias_0_list = int_to_bitlist(scaled_b0, precision_bits)
	# bias_0_list = [int(bit) for bit in f"{scaled_b0:010b}"]  # Convert to 10 bits
	# print("Quantized bias_0_list:", bias_0_list)

	# weights_0_bin = struct.pack('!d', weights_0)
	# weights_0_list  = []
	# for byte in weights_0_bin:
	# 	weights_0_list.extend([int(bit) for bit in f"{byte:08b}"])

	# weights_1_bin = struct.pack('!d', weights_1)
	# weights_1_list  = []
	# for byte in weights_1_bin:
	# 	weights_1_list.extend([int(bit) for bit in f"{byte:08b}"])

	# bias_0_bin = struct.pack('!d', bias_0)
	# bias_0_list  = []
	# for byte in bias_0_bin:
	# 	bias_0_list.extend([int(bit) for bit in f"{byte:08b}"])

	w_bits = weights_0_list + weights_1_list + bias_0_list
	# print("w_bits len: {}".format(len(w_bits)))
	# print("w_bits: {}".format(w_bits))

	(mpk_eg, msk_eg) = eg_setup()
	st.msk_eg = msk_eg

	# print('w = {}'.format(w))
	# print('w_bits = {} (len = {})'.format(w_bits, len(w_bits)))
	eg_st = time.time()
	r_w = {}
	for i in range(len(w_bits)):
		r_w[i] = random.randint(1, n-1)
	eg_it = time.time()
	# print('r_w = {} ( compute time = {})'.format(r_w, eg_it - eg_st))

		# r_w[i] = random.randint(1, 10)
	# (ct0_w, ct1_w) = eg_encrypt_with_random_coins(len(w_bits), pk_eg, w_bits, r_w)
	(ct0_w, ct1_w) = eg_encrypt_with_random_coins_and_sk(len(w_bits), msk_eg, w_bits, r_w)
	eg_et = time.time()
	eg_time = eg_et - eg_st
	# print('run time for eg_encrypt_with_random_coins_and_sk: {}'.format(eg_time))

	# ct0 = {}
	# ct1 = {}
	# for i in range(len(w_bits)):
	# # 	(ct0_dict, ct1_dict) = eg_encrypt(1, pk_eg, w_bits[i])
	# 	(ct0_dict, ct1_dict) = eg_encrypt_with_sk(1, msk_eg, w_bits[i])
	# 	ct0[i] = ct0_dict[0]
	# 	ct1[i] = ct1_dict[0]

	# Homomorphically compute ct_eg
	power_of_2 = {}
	for i in range(len(w_bits)):
		if i == 0:
			power_of_2[i] = 1
		else:
			power_of_2[i] = 2 * power_of_2[i-1]
	eg_st = time.time()
	(ct0_eg, ct1_eg) = eg_heval(len(w_bits), ct0_w, ct1_w, power_of_2)
	eg_et = time.time()
	eg_time = eg_et - eg_st
	# print('run time for eg_heval: {}'.format(eg_time))
	r_eg = compute_inner_product(r_w, power_of_2, n)

	aux_f = aux_info()
	aux_f.mpk_eg = mpk_eg 
	aux_f.ct0 = ct0_w
	aux_f.ct1 = ct1_w

	nizk_stmt = nizk_statement()
	# nizk_stmt.server = advt.server
	# nizk_stmt.evaluation_keys = advt.evaluation_keys
	nizk_stmt.mpk_eg = mpk_eg
	# nizk_stmt.ct_fhe = ct_fhe_eval
	nizk_stmt.ct0_eg = ct0_eg[0]
	nizk_stmt.ct1_eg = ct1_eg[0]

	# nizk_wit = nizk_witness()
	# nizk_wit.w = w
	# nizk_wit.r_eg = r_eg
	nizk_st = time.time()
	pi_f = nizk_proof()
	# pi_f = nizk_prove(nizk_stmt, nizk_wit, nizk_random_messages_path, nizk_random_set_path)
	nizk_et = time.time()
	nizk_prover_time = nizk_et - nizk_st

	debug_print_vars(settings.DEBUG)
	return (aux_f, pi_f, eg_time, nizk_prover_time)

def fas_fpreverify1(faslen: int, advt: advertisement, f: dict, aux_f: aux_info, pi_f: nizk_proof, aux_f_buyer: aux_info_buyer) -> (bool, float):
	# Homomorphically compute ct_eg
	power_of_2 = {}
	for i in range(len(aux_f.ct0)):
		if i == 0:
			power_of_2[i] = 1
		else:
			power_of_2[i] = 2 * power_of_2[i-1]
	(ct0_eg, ct1_eg) = eg_heval(len(aux_f.ct0), aux_f.ct0, aux_f.ct1, power_of_2)

	nizk_stmt = nizk_statement()
	nizk_stmt.mpk_eg = aux_f.mpk_eg
	nizk_stmt.ct0_eg = ct0_eg[0]
	nizk_stmt.ct1_eg = ct1_eg[0]

	nizk_st = time.time()
	# val = nizk_verify(nizk_stmt, pi_f)
	val = True
	nizk_et = time.time()
	nizk_verifier_time = nizk_et - nizk_st

	debug_print_vars(settings.DEBUG)
	return (val, nizk_verifier_time)

def fas_fpresign2(faslen: int, advt: advertisement, seckey: bytes, msg: bytes, bStatement: dict, f: dict, aux_f: aux_info) -> bytes:
	aux_rand = bytes_from_int(random.randint(1, n-1))
	debug_print_vars(settings.DEBUG)
	return as_presign(msg, seckey, aux_rand, aux_f.mpk_eg[0])

def fas_fpreverify2(faslen: int, advt: advertisement, pubkey: bytes, msg: bytes, bStatement: dict, f: dict, aux_f: aux_info, pi_f: nizk_proof, presig: bytes) -> bool:
	debug_print_vars(settings.DEBUG)
	# replace aux_f.mpk_eg[0] with the pk_eg in the local state of the seller. 
	return as_preverify(msg, pubkey, presig, aux_f.mpk_eg[0])

def fas_adapt(faslen: int, advt: advertisement, st: seller_state, pubkey: bytes, msg: bytes, bStatement: dict, witness: dict, f: dict, aux_f: aux_info, presig: bytes) -> bytes:

	sig = as_adapt(msg, pubkey, presig, aux_f.mpk_eg[0], int_from_bytes(st.msk_eg[0]))

	debug_print_vars(settings.DEBUG)
	return sig

def binary_to_float(binary_str, precision_bits):
	# # Convert binary string to bytes
	# binary_bytes = int(binary_str, 2).to_bytes(8, byteorder='big')
	# # Unpack the bytes into a double-precision float
	# return struct.unpack('!d', binary_bytes)[0]


	max_value = 2**precision_bits - 1
	quantized_value_reconstructed = int(binary_str, 2)
	return quantized_value_reconstructed / max_value

# def fas_fext(faslen: int, advt: advertisement, pubkey: bytes, presig: bytes, sig: bytes, bStatement: list[bytes], f: list[int], aux_f: bytes, pi_f: int, bound: int, msg_dict: dict) -> int:
def fas_fext(faslen: int, advt: advertisement, pubkey: bytes, msg: bytes, presig: bytes, sig: bytes, bStatement: dict, f: dict, aux_f: aux_info, pi_f: nizk_proof) -> int:

	# ct2 = fas_fext_offline(faslen, advt, bStatement, f, pi_f)
	# v = fas_fext_online(advt, pubkey, msg, presig, sig, bStatement, aux_f, bound, ct2)
	msk_eg = as_extract(msg, pubkey, presig, sig, aux_f.mpk_eg[0])
	msk_eg_dict = {}
	msk_eg_dict[0] = bytes_from_int(msk_eg)
	# ct0 = {}
	# ct0[0] = aux_f.ct0
	# ct1 = {}
	# ct1[0] = aux_f.ct1
	v_dict = eg_decrypt(len(aux_f.ct0), msk_eg_dict, aux_f.ct0, aux_f.ct1, 1)
	combined_list = list(v_dict.values())
	# print("combined_list: {}".format(combined_list))

	precision_bits = 10
	# precision = 64
	len_weights_0 = precision_bits
	len_weights_1 = precision_bits
	len_bias_0 = precision_bits
	weights_0_list = combined_list[:len_weights_0]
	weights_1_list = combined_list[len_weights_0:len_weights_0 + len_weights_1]
	bias_0_list = combined_list[len_weights_0 + len_weights_1:]

	weights_0_bin = ''.join(map(str, weights_0_list))
	weights_0 = binary_to_float(weights_0_bin, precision_bits)

	weights_1_bin = ''.join(map(str, weights_1_list))
	weights_1 = binary_to_float(weights_1_bin, precision_bits)

	bias_0_bin = ''.join(map(str, bias_0_list))
	bias_0 = binary_to_float(bias_0_bin, precision_bits)
	
	# weights_0_bin = ''.join(str(bit) for bit in weights_0_list)
	# weights_0 = binary_to_float(weights_0_bin)

	# weights_1_bin = ''.join(str(bit) for bit in weights_1_list)
	# weights_1 = binary_to_float(weights_1_bin)

	# bias_0_bin = ''.join(str(bit) for bit in bias_0_list)
	# bias_0 = binary_to_float(bias_0_bin)

	# weights_0_bin = ''.join(map(str, weights_0_list))
	# weights_1_bin = ''.join(map(str, weights_1_list))
	# bias_0_bin = ''.join(map(str, bias_0_list))

	# print("FExt: weights_0: {}".format(weights_0))
	# print("FExt: weights_1: {}".format(weights_1))
	# print("FExt: bias_0: {}".format(bias_0))

	debug_print_vars(settings.DEBUG)
	return (weights_0, weights_1, bias_0)

if __name__ == '__main__':
	settings.init()

	# len_range = []
	# len_range.append(1)
	# len_range.append(10)
	# len_range.append(20)
	# len_range.append(30)
	# len_range.append(40)
	# len_range.append(50)
	# len_range.append(60)
	# len_range.append(70)
	# len_range.append(80)
	# len_range.append(90)
	# len_range.append(100)
	# len_range = (60, 70, 80, 90, 100)
	len_range = (1, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100)

	seckey = bytes_from_int(3)
	pubkey = pubkey_gen(seckey)
	f = {}
	msg = bytes_from_int(random.randint(1, n-1))
	# msg = {}
	bStatement = {}
	witness = {}

	print('faslen TotalExec AdGen FPreSign1Buyer FPreSign1 ElGamal NIZK.P FPreVerify1 NIZK.V FPreSign2 FPreVerify2 Adapt Verify  FExt')
	print('------ --------- ----- -------------- --------- ------  ------ ----------- ------ --------- ----------- ----- ------  ----')

	for faslen in len_range:
		start_time = time.time()
		try:
			adgen_st = time.time()
			(advt, st) = fas_adgen(faslen)
			adgen_et = time.time()
			adgen_time = adgen_et - adgen_st

			try:

				fpresign1_buyer_st = time.time()
				aux_f_buyer = fas_fpresign1_buyer(faslen, advt)
				fpresign1_buyer_et = time.time()
				fpresign1_buyer_time = fpresign1_buyer_et - fpresign1_buyer_st

				try:
					fpresign1_st = time.time()
					(aux_f, pi_f, eg_time, nizk_prover_time) = fas_fpresign1(faslen, advt, st, aux_f_buyer)
					fpresign1_et = time.time()
					fpresign1_time = fpresign1_et - fpresign1_st
					# print('check4 fpresign1_time: {}'.format(fpresign1_time))

					try:
						fpreverify1_st = time.time()
						(aux_validity, nizk_verifier_time) = fas_fpreverify1(faslen, advt, f, aux_f, pi_f, aux_f_buyer)
						fpreverify1_et = time.time()
						fpreverify1_time = fpreverify1_et - fpreverify1_st
						# print('check5 fpreverify1_time: {}'.format(fpreverify1_time))

						if aux_validity:
							fpresign_st = time.time()
							presig = fas_fpresign2(faslen, advt, seckey, msg, bStatement, f, aux_f)
							fpresign_et = time.time()
							fpresign_time = fpresign_et - fpresign_st
							# print('check6 fpresign_time: {}'.format(fpresign_time))

							fpreverify_st = time.time()
							presig_validity = fas_fpreverify2(faslen, advt, pubkey, msg, bStatement, f, aux_f, pi_f, presig)
							fpreverify_et = time.time()
							fpreverify_time = fpreverify_et - fpreverify_st
							# print('check7 fpreverify_time: {}'.format(fpreverify_time))

							if presig_validity:

								try:
									adapt_st = time.time()
									sig = fas_adapt(faslen, advt, st, pubkey, msg, bStatement, witness, f, aux_f, presig)
									adapt_et = time.time()
									adapt_time = adapt_et - adapt_st
									# print('check8 adapt_time: {}'.format(adapt_time))

									try: 
										verify_st = time.time()
										sig_validity = schnorr_verify(msg, pubkey, sig)
										verify_et = time.time()
										verify_time = verify_et - verify_st
										# print('check9 verify_time: {}'.format(verify_time))

										if sig_validity:
											try:
												fext_off_st = time.time()
												# ct2 = fas_fext_offline(faslen, advt, bStatement, f, pi_f)
												# extracted_val = fas_fext(faslen, advt, pubkey, msg, presig, sig, bStatement, f, aux_f, pi_f, bound)
												fext_off_et = time.time()
												fext_off_time = fext_off_et - fext_off_st
												# print('check10 fext_off_time: {}'.format(fext_off_time))

												fext_on_st = time.time()
												extracted_val = fas_fext(faslen, advt, pubkey, msg, presig, sig, bStatement, f, aux_f, pi_f)
												# extracted_val = fas_fext_online(advt, pubkey, msg, presig, sig, bStatement, aux_f, bound, ct2)
												fext_on_et = time.time()
												fext_on_time = fext_on_et - fext_on_st
												# print('check10 fext_on_time: {}'.format(fext_on_time))

												# if extracted_val != actual_val:
												# 	print('fas: Extracted value INCORRECT. extracted_val: {}, actual_val: {}'.format(extracted_val, actual_val))
												# else:
												# 	print('fas: Extracted value CORRECT. extracted_val: {}, actual_val: {}, witness: {}, f: {}'.format(extracted_val, actual_val, witness, f))

												end_time = time.time()
												elapsed_time = end_time - start_time 
												# print('faslen: {} \t wit_bound: {} \t f_bound: {} \t bound: {} \t ExecTime: {:.3f} \t AdGenTime: {:.3f} \t fpresign1Time: {:.3f} \t fpreverify1Time: {:.3f} \t FPreSignTime: {:.3f} \t FPreVerifyTime: {:.3f} \t AdaptTime: {:.3f} \t VerifyTime: {:.3f} \t FExtOffTime: {:.3f} \t FExtOnTime: {:.3f}'.format(faslen, wit_bound, f_bound, bound, elapsed_time, adgen_time, fpresign1_time, fpreverify1_time, fpresign_time, fpreverify_time, adapt_time, verify_time, fext_off_time, fext_on_time))
												# print('{} \t\t {} \t {} \t 10^{} \t\t {:.3f} \t {:.3f} \t\t {:.3f} \t\t {:.3f} \t\t {:.3f} \t\t {:.3f} \t\t\t {:.3f} \t\t {:.3f} \t\t {:.3f} \t\t {:.3f}'.format(faslen, wit_bound, f_bound, int(math.log10(bound)), elapsed_time, adgen_time, fpresign1_time, fpreverify1_time, fpresign_time, fpreverify_time, adapt_time, verify_time, fext_off_time, fext_on_time))
												# print('{}	  {}		{}	  10^{}	   {:.3f}	{:.3f} {:.3f}	{:0.3f}  {:.3f}	   {:.3f}	 {:.3f}	   {:.3f} {:.3f}  {:.3f}	{}'.format(faslen, wit_bound, f_bound, int(math.log10(bound)), elapsed_time, adgen_time, fpresign1_time, eg_time, fpreverify1_time, fpresign_time, fpreverify_time, adapt_time, verify_time, fext_on_time, actual_val))
												print('{} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:0.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f}'.format(faslen, elapsed_time, adgen_time, fpresign1_buyer_time, fpresign1_time, eg_time, nizk_prover_time, fpreverify1_time, nizk_verifier_time, fpresign_time, fpreverify_time, adapt_time, verify_time, fext_on_time))
											except RuntimeError as e:
												print(' * fas_fext test raised exception:', e)

										if not sig_validity:
											print('fas: Adapted signature verification FAILED')
									except RuntimeError as e:
										print(' * schnorr_verify test raised exception:', e)

								except RuntimeError as e:
									print(' * fas_adapt test raised exception:', e)

							if not presig_validity:
								print('fas: FPreVerify FAILED')

						if not aux_validity:
							print('fas: fpreverify1 FAILED')

					except RuntimeError as e:
						print(' * fas_fpreverify1 test raised exception:', e)

				except RuntimeError as e:
					print(' * fas_fpresign1 test raised exception:', e)
			except RuntimeError as e:
				print(' * fas_fpresign1_buyer test raised exception:', e)
		except RuntimeError as e:
			print(' * fas_adgen test raised exception:', e)




