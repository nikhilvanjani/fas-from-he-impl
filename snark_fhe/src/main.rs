use rustlearn::prelude::*;
use rustlearn::datasets::iris;
use rustlearn::cross_validation::CrossValidation;
use rustlearn::linear_models::sgdclassifier::Hyperparameters;
use rustlearn::metrics::accuracy_score;
use rand::{SeedableRng, StdRng};

fn main() {

    let (data, target) = iris::load_data();

    let mut test_accuracy = 0.0;

    let no_splits = 10;

    let mut cv = CrossValidation::new(data.rows(), no_splits);
    cv.set_rng(StdRng::from_seed(&[100]));

    for (train_idx, test_idx) in cv {
        let x_train = data.get_rows(&train_idx);
        let x_test = data.get_rows(&test_idx);

        let y_train = target.get_rows(&train_idx);

        let mut model = Hyperparameters::new(data.cols())
            .learning_rate(0.5)
            .l2_penalty(0.0)
            .l1_penalty(0.0)
            .one_vs_rest();

        for _ in 0..20 {
            model.fit(&x_train, &y_train).unwrap();
        }

        let y_hat = model.predict(&x_test).unwrap();

        test_accuracy += accuracy_score(&target.get_rows(&test_idx), &y_hat);

        let sgd = &model.models()[0];

        let coeffs = sgd.get_coefficients().data();

        println!("Coefficients {:?}", coeffs);
    }

    test_accuracy /= no_splits as f32;

    println!("Accuracy {}", test_accuracy);
}
