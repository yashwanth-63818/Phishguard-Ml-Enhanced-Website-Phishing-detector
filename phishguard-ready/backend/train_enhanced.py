"""
PhishGuard Training & Model Management System

This module consolidates all training and model management functionality:
- Enhanced model training with multiple algorithms
- Hyperparameter optimization
- Model validation and comparison
- Performance monitoring
- Automated model selection

Replaces the simple train_model.py with a comprehensive training system.
"""

import pandas as pd
import numpy as np
import joblib
import os
import time
from datetime import datetime
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV
from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score, 
                           confusion_matrix, classification_report, roc_auc_score, roc_curve)
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, VotingClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier
import matplotlib.pyplot as plt
import seaborn as sns
from typing import Dict, List, Tuple, Any
import warnings
import logging

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Suppress warnings for cleaner output
warnings.filterwarnings('ignore', category=UserWarning)
warnings.filterwarnings('ignore', category=FutureWarning)

class PhishGuardTrainingManager:
    """
    Comprehensive training and model management system for PhishGuard
    
    Features:
    - Multiple algorithm support
    - Automated hyperparameter tuning  
    - Model comparison and selection
    - Performance visualization
    - Cross-validation
    - Model persistence and versioning
    """
    
    def __init__(self, data_path: str = None, base_dir: str = None):
        """
        Initialize the training manager
        
        Args:
            data_path: Path to training data CSV
            base_dir: Base directory for model storage
        """
        self.base_dir = base_dir or os.path.dirname(__file__)
        self.data_path = data_path or os.path.join(self.base_dir, "phishing_data.csv")
        self.model_dir = os.path.join(self.base_dir, "models")
        
        # Create models directory
        os.makedirs(self.model_dir, exist_ok=True)
        
        # Training data
        self.data = None
        self.features = None
        self.labels = None
        self.X_train = None
        self.X_test = None
        self.y_train = None
        self.y_test = None
        self.feature_names = None
        
        # Trained models
        self.models = {}
        self.model_performance = {}
        self.best_model = None
        self.best_model_name = None
        
        # Training configuration
        self.test_size = 0.2
        self.random_state = 42
        self.cv_folds = 5
        
        logger.info("🏭 PhishGuard Training Manager initialized")
    
    def load_and_prepare_data(self) -> bool:
        """
        Load training data and prepare features
        
        Returns:
            bool: True if data loaded successfully
        """
        try:
            logger.info(f"📊 Loading training data from {self.data_path}")
            
            if not os.path.exists(self.data_path):
                logger.error(f"❌ Training data file not found: {self.data_path}")
                return False
            
            # Load data
            self.data = pd.read_csv(self.data_path)
            logger.info(f"✅ Loaded {len(self.data)} samples")
            
            # Check data structure
            if 'URL' not in self.data.columns or 'label' not in self.data.columns:
                logger.error("❌ Data must contain 'URL' and 'label' columns")
                return False
            
            # Extract features from URLs
            logger.info("🔧 Extracting features from URLs...")
            start_time = time.time()
            
            # Import feature extraction
            try:
                from phishguard_core import phishguard
                extract_func = phishguard.extract_features_from_url
            except ImportError:
                from my_features import extract_features_from_url
                extract_func = extract_features_from_url
            
            self.features = np.array([extract_func(url) for url in self.data['URL']])
            self.labels = self.data['label'].values
            
            extraction_time = time.time() - start_time
            logger.info(f"✅ Feature extraction completed in {extraction_time:.2f}s")
            logger.info(f"📈 Feature shape: {self.features.shape}")
            
            # Create feature names
            self.feature_names = [
                'URLLength', 'DomainLength', 'IsDomainIP', 'URLSimilarityIndex', 
                'CharContinuationRate', 'TLDLegitimateProb', 'URLCharProb', 'TLDLength',
                'NoOfSubDomain', 'HasObfuscation', 'NoOfObfuscatedChar', 'ObfuscationRatio',
                'NoOfLettersInURL', 'LetterRatioInURL', 'NoOfDigitsInURL', 'DigitRatioInURL',
                'NoOfEqualsInURL', 'NoOfQMarkInURL', 'NoOfAmpersandInURL', 
                'NoOfOtherSpecialCharsInURL', 'SpecialCharRatioInURL', 'IsHTTPS'
            ]
            
            # Split data
            self.X_train, self.X_test, self.y_train, self.y_test = train_test_split(
                self.features, self.labels, 
                test_size=self.test_size, 
                random_state=self.random_state,
                stratify=self.labels
            )
            
            logger.info(f"📊 Training set: {len(self.X_train)} samples")
            logger.info(f"📊 Test set: {len(self.X_test)} samples")
            logger.info(f"📊 Class distribution (training): {np.bincount(self.y_train)}")
            
            return True
            
        except Exception as e:
            logger.error(f"❌ Error loading data: {str(e)}")
            return False
    
    def get_model_configurations(self) -> Dict[str, Dict]:
        """
        Get model configurations with hyperparameters
        
        Returns:
            Dictionary of model configurations
        """
        return {
            'decision_tree': {
                'model': DecisionTreeClassifier(random_state=self.random_state),
                'params': {
                    'max_depth': [5, 10, 15, None],
                    'min_samples_split': [20, 50, 100],
                    'min_samples_leaf': [10, 20, 50],
                    'max_features': ['sqrt', 'log2', None]
                }
            },
            'random_forest': {
                'model': RandomForestClassifier(random_state=self.random_state),
                'params': {
                    'n_estimators': [50, 100, 200],
                    'max_depth': [10, 20, None],
                    'min_samples_split': [20, 50],
                    'min_samples_leaf': [10, 20],
                    'max_features': ['sqrt', 'log2']
                }
            },
            'xgboost': {
                'model': XGBClassifier(
                    random_state=self.random_state,
                    eval_metric='logloss',
                    use_label_encoder=False,
                    verbosity=0
                ),
                'params': {
                    'n_estimators': [100, 200, 300],
                    'max_depth': [3, 6, 9],
                    'learning_rate': [0.01, 0.1, 0.2],
                    'subsample': [0.8, 0.9, 1.0],
                    'colsample_bytree': [0.8, 0.9, 1.0]
                }
            },
            'gradient_boosting': {
                'model': GradientBoostingClassifier(random_state=self.random_state),
                'params': {
                    'n_estimators': [100, 200],
                    'max_depth': [3, 5, 7],
                    'learning_rate': [0.05, 0.1, 0.2],
                    'subsample': [0.8, 0.9, 1.0]
                }
            },
            'logistic_regression': {
                'model': LogisticRegression(random_state=self.random_state, max_iter=1000),
                'params': {
                    'C': [0.1, 1.0, 10.0, 100.0],
                    'penalty': ['l1', 'l2'],
                    'solver': ['liblinear', 'saga']
                }
            }
        }
    
    def train_model(self, model_name: str, use_grid_search: bool = False) -> Dict[str, Any]:
        """
        Train a single model with optional hyperparameter tuning
        
        Args:
            model_name: Name of the model to train
            use_grid_search: Whether to use grid search for hyperparameter tuning
            
        Returns:
            Dictionary with training results
        """
        logger.info(f"🏋️ Training {model_name.replace('_', ' ').title()}...")
        
        start_time = time.time()
        
        model_configs = self.get_model_configurations()
        if model_name not in model_configs:
            logger.error(f"❌ Unknown model: {model_name}")
            return {"error": f"Unknown model: {model_name}"}
        
        config = model_configs[model_name]
        
        try:
            if use_grid_search and len(config['params']) > 0:
                # Hyperparameter tuning with GridSearchCV
                logger.info(f"🔍 Performing hyperparameter tuning for {model_name}...")
                
                # Simplified parameter grid for faster training
                simplified_params = {}
                for param, values in config['params'].items():
                    simplified_params[param] = values[:2]  # Take only first 2 values for speed
                
                grid_search = GridSearchCV(
                    config['model'],
                    simplified_params,
                    cv=3,  # Reduced CV folds for speed
                    scoring='f1',
                    n_jobs=-1,
                    verbose=0
                )
                
                grid_search.fit(self.X_train, self.y_train)
                best_model = grid_search.best_estimator_
                best_params = grid_search.best_params_
                
                logger.info(f"✅ Best parameters for {model_name}: {best_params}")
            else:
                # Train with default parameters
                best_model = config['model']
                best_model.fit(self.X_train, self.y_train)
                best_params = {}
            
            # Make predictions
            y_pred_train = best_model.predict(self.X_train)
            y_pred_test = best_model.predict(self.X_test)
            y_pred_proba_test = best_model.predict_proba(self.X_test)[:, 1] if hasattr(best_model, 'predict_proba') else None
            
            # Calculate metrics
            train_accuracy = accuracy_score(self.y_train, y_pred_train)
            test_accuracy = accuracy_score(self.y_test, y_pred_test)
            test_precision = precision_score(self.y_test, y_pred_test, average='weighted')
            test_recall = recall_score(self.y_test, y_pred_test, average='weighted')
            test_f1 = f1_score(self.y_test, y_pred_test, average='weighted')
            
            # ROC AUC if probabilities available
            test_auc = roc_auc_score(self.y_test, y_pred_proba_test) if y_pred_proba_test is not None else None
            
            # Cross-validation score
            cv_scores = cross_val_score(best_model, self.features, self.labels, cv=self.cv_folds)
            
            training_time = time.time() - start_time
            
            # Store model and performance
            self.models[model_name] = best_model
            performance = {
                'model_name': model_name,
                'train_accuracy': train_accuracy,
                'test_accuracy': test_accuracy,
                'test_precision': test_precision,
                'test_recall': test_recall,
                'test_f1': test_f1,
                'test_auc': test_auc,
                'cv_mean': cv_scores.mean(),
                'cv_std': cv_scores.std(),
                'training_time': training_time,
                'best_params': best_params,
                'confusion_matrix': confusion_matrix(self.y_test, y_pred_test).tolist()
            }
            self.model_performance[model_name] = performance
            
            logger.info(f"✅ {model_name} training completed in {training_time:.2f}s")
            logger.info(f"   Test Accuracy: {test_accuracy:.4f}")
            logger.info(f"   Test F1 Score: {test_f1:.4f}")
            logger.info(f"   CV Score: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")
            
            return performance
            
        except Exception as e:
            logger.error(f"❌ Error training {model_name}: {str(e)}")
            return {"error": str(e)}
    
    def train_all_models(self, use_grid_search: bool = False) -> Dict[str, Any]:
        """
        Train all configured models
        
        Args:
            use_grid_search: Whether to use grid search for hyperparameter tuning
            
        Returns:
            Dictionary with all training results
        """
        logger.info("🚀 Training all models...")
        
        model_configs = self.get_model_configurations()
        results = {}
        
        for model_name in model_configs.keys():
            try:
                result = self.train_model(model_name, use_grid_search)
                results[model_name] = result
            except Exception as e:
                logger.error(f"❌ Failed to train {model_name}: {str(e)}")
                results[model_name] = {"error": str(e)}
        
        # Select best model
        self.select_best_model()
        
        return results
    
    def select_best_model(self) -> str:
        """
        Select the best performing model based on multiple metrics
        
        Returns:
            Name of the best model
        """
        if not self.model_performance:
            logger.error("❌ No trained models available for selection")
            return None
        
        logger.info("🏆 Selecting best model...")
        
        # Calculate composite score for each model
        best_score = -1
        best_name = None
        
        for model_name, performance in self.model_performance.items():
            if 'error' in performance:
                continue
            
            # Weighted composite score
            score = (
                0.4 * performance['test_accuracy'] +
                0.3 * performance['test_f1'] +
                0.2 * performance['cv_mean'] +
                0.1 * performance['test_precision']
            )
            
            logger.info(f"📊 {model_name}: composite score = {score:.4f}")
            
            if score > best_score:
                best_score = score
                best_name = model_name
        
        if best_name:
            self.best_model = self.models[best_name]
            self.best_model_name = best_name
            logger.info(f"🏆 Best model selected: {best_name.replace('_', ' ').title()}")
            logger.info(f"   Composite score: {best_score:.4f}")
        
        return best_name
    
    def save_models(self) -> bool:
        """
        Save all trained models and the best model
        
        Returns:
            bool: True if models saved successfully
        """
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            
            # Save all individual models
            for model_name, model in self.models.items():
                model_path = os.path.join(self.model_dir, f"phishing_model_{model_name}_{timestamp}.pkl")
                joblib.dump(model, model_path)
                logger.info(f"💾 Saved {model_name} to {model_path}")
            
            # Save best model as the main model
            if self.best_model:
                main_model_path = os.path.join(self.base_dir, "phishing_model.pkl")
                joblib.dump(self.best_model, main_model_path)
                logger.info(f"💾 Best model ({self.best_model_name}) saved as {main_model_path}")
                
                # Save model metadata
                metadata = {
                    'best_model': self.best_model_name,
                    'timestamp': timestamp,
                    'performance': self.model_performance,
                    'feature_names': self.feature_names,
                    'training_samples': len(self.X_train),
                    'test_samples': len(self.X_test)
                }
                
                metadata_path = os.path.join(self.base_dir, "model_metadata.json")
                import json
                with open(metadata_path, 'w') as f:
                    json.dump(metadata, f, indent=2, default=str)
                logger.info(f"📋 Model metadata saved to {metadata_path}")
            
            return True
            
        except Exception as e:
            logger.error(f"❌ Error saving models: {str(e)}")
            return False
    
    def generate_training_report(self) -> str:
        """
        Generate a comprehensive training report
        
        Returns:
            Formatted training report string
        """
        if not self.model_performance:
            return "❌ No training results available"
        
        report = []
        report.append("="*80)
        report.append("📊 PHISHGUARD MODEL TRAINING REPORT")
        report.append("="*80)
        report.append(f"Training Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Training Samples: {len(self.X_train) if self.X_train is not None else 'N/A'}")
        report.append(f"Test Samples: {len(self.X_test) if self.X_test is not None else 'N/A'}")
        report.append("")
        
        # Model comparison table
        report.append("🏆 MODEL PERFORMANCE COMPARISON:")
        report.append("-"*80)
        report.append(f"{'Model':<20} {'Accuracy':<10} {'Precision':<10} {'Recall':<10} {'F1 Score':<10} {'CV Score':<10}")
        report.append("-"*80)
        
        # Sort models by test accuracy
        sorted_models = sorted(
            self.model_performance.items(),
            key=lambda x: x[1].get('test_accuracy', 0) if 'error' not in x[1] else 0,
            reverse=True
        )
        
        for model_name, perf in sorted_models:
            if 'error' not in perf:
                report.append(
                    f"{model_name.replace('_', ' ').title():<20} "
                    f"{perf['test_accuracy']:<10.4f} "
                    f"{perf['test_precision']:<10.4f} "
                    f"{perf['test_recall']:<10.4f} "
                    f"{perf['test_f1']:<10.4f} "
                    f"{perf['cv_mean']:<10.4f}"
                )
            else:
                report.append(f"{model_name.replace('_', ' ').title():<20} ERROR: {perf['error']}")
        
        report.append("-"*80)
        
        # Best model details
        if self.best_model_name and self.best_model_name in self.model_performance:
            best_perf = self.model_performance[self.best_model_name]
            report.append("")
            report.append(f"🥇 BEST MODEL: {self.best_model_name.replace('_', ' ').title()}")
            report.append("-"*40)
            report.append(f"Test Accuracy:  {best_perf['test_accuracy']:.4f}")
            report.append(f"Test Precision: {best_perf['test_precision']:.4f}")
            report.append(f"Test Recall:    {best_perf['test_recall']:.4f}")
            report.append(f"Test F1 Score:  {best_perf['test_f1']:.4f}")
            if best_perf['test_auc']:
                report.append(f"Test AUC:       {best_perf['test_auc']:.4f}")
            report.append(f"CV Score:       {best_perf['cv_mean']:.4f} ± {best_perf['cv_std']:.4f}")
            report.append(f"Training Time:  {best_perf['training_time']:.2f}s")
            
            # Confusion Matrix
            cm = np.array(best_perf['confusion_matrix'])
            report.append("")
            report.append("📊 CONFUSION MATRIX:")
            report.append(f"                Predicted")
            report.append(f"                Safe  Phishing")
            report.append(f"Actual   Safe   {cm[1,1]:<6} {cm[1,0]:<6}")
            report.append(f"      Phishing  {cm[0,1]:<6} {cm[0,0]:<6}")
            
            # Calculate additional metrics
            tn, fp, fn, tp = cm[1,1], cm[1,0], cm[0,1], cm[0,0]
            false_positive_rate = fp / (fp + tn) * 100 if (fp + tn) > 0 else 0
            false_negative_rate = fn / (fn + tp) * 100 if (fn + tp) > 0 else 0
            
            report.append("")
            report.append("📈 ADDITIONAL METRICS:")
            report.append(f"False Positive Rate: {false_positive_rate:.2f}% (legitimate flagged as phishing)")
            report.append(f"False Negative Rate: {false_negative_rate:.2f}% (phishing flagged as safe)")
        
        report.append("")
        report.append("✅ Training completed successfully!")
        report.append("="*80)
        
        return "\n".join(report)
    
    def run_complete_training(self, use_grid_search: bool = False, save_models: bool = True) -> Dict[str, Any]:
        """
        Run the complete training pipeline
        
        Args:
            use_grid_search: Whether to use hyperparameter tuning
            save_models: Whether to save trained models
            
        Returns:
            Complete training results
        """
        logger.info("🚀 Starting complete PhishGuard model training pipeline...")
        
        start_time = time.time()
        
        # Load and prepare data
        if not self.load_and_prepare_data():
            return {"error": "Failed to load training data"}
        
        # Train all models
        training_results = self.train_all_models(use_grid_search)
        
        # Save models if requested
        if save_models and self.models:
            self.save_models()
        
        total_time = time.time() - start_time
        
        # Generate and print report
        report = self.generate_training_report()
        print(report)
        
        # Save report
        report_path = os.path.join(self.base_dir, f"training_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        with open(report_path, 'w') as f:
            f.write(report)
        logger.info(f"📄 Training report saved to {report_path}")
        
        return {
            "success": True,
            "total_time": total_time,
            "best_model": self.best_model_name,
            "training_results": training_results,
            "report": report,
            "models_saved": save_models
        }

def main():
    """Main training function"""
    print("🏭 PhishGuard Training & Model Management System")
    print("This will train and evaluate multiple models for phishing detection")
    print("")
    
    # Initialize training manager
    trainer = PhishGuardTrainingManager()
    
    try:
        # Run complete training
        results = trainer.run_complete_training(
            use_grid_search=False,  # Set to True for hyperparameter tuning (slower)
            save_models=True
        )
        
        if "error" in results:
            print(f"❌ Training failed: {results['error']}")
            return
        
        print(f"\n⏱️ Total training time: {results['total_time']:.2f} seconds")
        print(f"🏆 Best model: {results['best_model']}")
        print("\n✅ Training pipeline completed successfully!")
        
    except KeyboardInterrupt:
        print("\n🛑 Training interrupted by user")
    except Exception as e:
        print(f"❌ Training failed with error: {str(e)}")
        logger.error(f"Training error: {str(e)}")

if __name__ == "__main__":
    main()