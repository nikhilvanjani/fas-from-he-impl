# from .concrete.ml.sklearn import DecisionTreeClassifier
from zama_concrete_ml.src.concrete.ml.sklearn import DecisionTreeClassifier
from zama_concrete_ml.src.concrete.ml.deployment import FHEModelDev, FHEModelClient, FHEModelServer
import numpy as np

from sklearn.datasets import make_classification
from sklearn.model_selection import train_test_split
from zama_concrete_ml.src.concrete.ml.sklearn import LogisticRegression

from zama_concrete_ml.src.concrete.fhe.values import ValueDescription

# Define the directory for FHE client/server files
fhe_directory = './fhe_client_server_files/'

# client data should be (1, n_features) dimension
def run_fhe_client_and_server_single_data(fhe_directory, client_data, client, server):

	
	# Client pre-processes client_data
	# print('client_data: {}'.format(str(ValueDescription.of(client_data, is_encrypted=False))))
	encrypted_data = client.quantize_encrypt_serialize(client_data)
	# print('encrypted_data: {}'.format(str(ValueDescription.of(encrypted_data, is_encrypted=True))))

	# Server processes the encrypted data
	serialized_evaluation_keys = client.get_serialized_evaluation_keys()
	encrypted_result = server.run(encrypted_data, serialized_evaluation_keys)

	# Client decrypts the result
	result = client.deserialize_decrypt_dequantize(encrypted_result)
	return result

# client data could be (n_samples, n_features) dimension
def run_fhe_client_and_server(fhe_directory, model, client_data):
	# Setup the development environment
	dev = FHEModelDev(path_dir=fhe_directory, model=model)
	dev.save()

	# Setup the client
	client = FHEModelClient(path_dir=fhe_directory, key_dir="/tmp/keys_client")

	# Setup the server
	server = FHEModelServer(path_dir=fhe_directory)
	server.load()

	result_list = []
	for client_data_i in client_data:
		# Expected shape is (1, n_features) while client_data_i
		# is of shape (n_features,)
		client_data_i = np.expand_dims(client_data_i, 0)
		result_i = run_fhe_client_and_server_single_data(fhe_directory, client_data_i, client, server)
		assert isinstance(result_i, np.ndarray)
		result_list.append(result_i[0])
	result = np.array(result_list)
	return result

def decision_tree_classifier(fhe_directory):
	# Initialize the Decision Tree model
	model = DecisionTreeClassifier()

	# Lets create a synthetic data-set
	x, y = make_classification(n_samples=100, class_sep=2, n_features=30, random_state=42)

	# Split the data-set into a train and test set
	X_train, X_test, y_train, y_test = train_test_split(
	    x, y, test_size=0.2, random_state=42
	)

	# Train and compile the model
	model.fit(X_train, y_train)
	model.compile(X_train)

	# We can simulate the predictions in the clear
	y_pred_clear = model.predict(X_test)

	fhe_directory += 'decision_tree_classifier/'

	y_proba = run_fhe_client_and_server(fhe_directory, model, X_test)
	y_pred_fhe = np.argmax(y_proba, axis=1)

	print("In clear  :", y_pred_clear)
	print("In FHE    :", y_pred_fhe)
	print(f"Similarity: {int((y_pred_fhe == y_pred_clear).mean()*100)}%")


def logistic_regression(fhe_directory):
	# Initialize the Decision Tree model
	model = LogisticRegression()

	# Lets create a synthetic data-set
	x, y = make_classification(n_samples=100, class_sep=2, n_features=30, random_state=42)

	# Split the data-set into a train and test set
	X_train, X_test, y_train, y_test = train_test_split(
	    x, y, test_size=0.2, random_state=42
	)
	# print('X_train: {}'.format(str(ValueDescription.of(X_train, is_encrypted=False))))
	# print('X_test: {}'.format(str(ValueDescription.of(X_test, is_encrypted=False))))
	# print('y_train: {}'.format(str(ValueDescription.of(y_train, is_encrypted=False))))
	# print('y_test: {}'.format(str(ValueDescription.of(y_test, is_encrypted=False))))


	# Now we train in the clear and quantize the weights
	model.fit(X_train, y_train)

	# We can simulate the predictions in the clear
	y_pred_clear = model.predict(X_test)

	# We then compile on a representative set
	model.compile(X_train)

	fhe_directory += 'logistic_regression/'

	# Finally we run the inference on encrypted inputs !
	# y_pred_fhe = model.predict(X_test, fhe="execute")
	y_proba = run_fhe_client_and_server(fhe_directory, model, X_test)
	y_pred_fhe = np.argmax(y_proba, axis=1)

	print("In clear  :", y_pred_clear)
	print("In FHE    :", y_pred_fhe)
	print(f"Similarity: {int((y_pred_fhe == y_pred_clear).mean()*100)}%")

	# Output:
	    # In clear  : [0 0 0 0 1 0 1 0 1 1 0 0 1 0 0 1 1 1 0 0]
	    # In FHE    : [0 0 0 0 1 0 1 0 1 1 0 0 1 0 0 1 1 1 0 0]
	    # Similarity: 100%

# decision_tree_classifier(fhe_directory)
logistic_regression(fhe_directory)


